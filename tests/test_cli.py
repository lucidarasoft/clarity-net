# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""cli.py: options, --startup, --save, one copy at a time, ports, server mode, and a full start and stop."""

import argparse
import base64
import contextlib
import io
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

import support
import claritynet
from claritynet import actions as actions_mod
from claritynet import auth, cli, log, vendors
from claritynet import scanner as scanner_mod
from claritynet.scanner import Scanner
from claritynet.server import DashboardServer
from claritynet.store import Store
from claritynet.system import ScanError


def args_for(*argv):
    return mock.patch.object(cli.sys, "argv", ["claritynet", *argv])


def running_file(test):
    """Point running.json at a file of this test's own."""
    path = support.SANDBOX / f"running-{test.id()}.json"
    patcher = mock.patch.object(cli, "running_file", return_value=path)
    patcher.start()
    test.addCleanup(patcher.stop)
    return path


def setUpModule():
    """No test asks this computer about a real server at boot (ServerSwitch looks for the scheduled task at start)."""
    patcher = mock.patch.object(actions_mod, "boot_server", return_value=False)
    patcher.start()
    unittest.addModuleCleanup(patcher.stop)


class Options(unittest.TestCase):
    def test_subnet(self):
        self.assertEqual(str(cli.subnet_type("192.168.1.7/24")), "192.168.1.0/24")
        for bad in ("my wifi", "10.0.0.0/21", "fe80::/120"):
            with self.assertRaises(argparse.ArgumentTypeError):
                cli.subnet_type(bad)

    def test_port(self):
        self.assertEqual(cli.port_type("9000"), 9000)
        for bad in ("0", "65536"):
            with self.assertRaises(argparse.ArgumentTypeError):
                cli.port_type(bad)
        with self.assertRaisesRegex(argparse.ArgumentTypeError, "isn't a port"):
            cli.port_type("http")

    def test_version(self):
        with args_for("--version"), contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual((stop.exception.code, out.getvalue().strip()), (0, f"ClarityNet {claritynet.version_text()}"))
        with mock.patch.object(claritynet, "__version__", "1.2.3"), mock.patch.object(claritynet, "__build__", "261116-0231-run57.1"):
            self.assertEqual(claritynet.version_text(), "1.2.3 (build 261116-0231-run57.1)")

    def test_run_py_starts_from_a_checkout(self):
        """The real entry point, as its own process: run.py puts src/ on the path and starts the CLI."""
        run_py = Path(__file__).resolve().parents[1] / "run.py"
        shown = subprocess.run([sys.executable, str(run_py), "--version"], capture_output=True, text=True, timeout=30)
        self.assertEqual((shown.returncode, shown.stdout.strip()), (0, f"ClarityNet {claritynet.version_text()}"))

    def test_bad_option_exits_with_usage(self):
        with args_for("--every", "7"), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)


class Commands(unittest.TestCase):
    def test_startup_on_with_port(self):
        with args_for("--startup", "on", "--port", "9000"), mock.patch.object(cli, "set_startup", return_value="Added x") as set_startup, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main()
        set_startup.assert_called_once_with(True, 9000)
        self.assertIn("Added x", out.getvalue())

    def test_startup_problem_exits_with_1(self):
        with args_for("--startup", "off"), mock.patch.object(cli, "set_startup", side_effect=OSError("read-only")), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 1)

    def test_tray_shows_only_the_icon_for_the_server(self):
        """--tray (Windows, from the sign-in entry): the icon for the server at boot, once per person; it never scans."""
        with args_for("--tray"), mock.patch.object(cli, "SYSTEM", "Linux"), contextlib.redirect_stdout(io.StringIO()) as out, \
                self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual((stop.exception.code, out.getvalue()), (2, "\n  --tray works on Windows only.\n\n"))
        for one, made in ((False, 0), (True, 1)):
            with args_for("--tray"), mock.patch.object(cli, "SYSTEM", "Windows"), mock.patch.object(cli, "only_one", return_value=one), \
                    mock.patch.object(cli, "Companion") as companion, mock.patch.object(cli, "Scanner") as scanner, \
                    self.assertRaises(SystemExit) as stop:
                cli.main()
            self.assertEqual((stop.exception.code, companion.call_count, companion.return_value.run.call_count), (0, made, made))
            scanner.assert_not_called()

    def test_the_server_at_boot_stops_at_once_when_turned_off_on_its_page(self):
        switch = mock.Mock(by="task")
        for off in (True, False):
            with args_for("--server"), mock.patch.object(cli, "find_running", return_value=None), \
                    mock.patch.object(cli, "started_by", return_value="task"), mock.patch.object(cli, "ServerSwitch", return_value=switch), \
                    mock.patch.object(cli, "server_turned_off", return_value=off), mock.patch.object(cli, "set_tray") as set_tray, \
                    mock.patch.object(cli, "start_server", side_effect=RuntimeError("started")), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                if off:
                    cli.main()
                else:
                    with self.assertRaisesRegex(RuntimeError, "started"):
                        cli.main()
            if off:
                self.assertIn("Server mode was turned off in Settings, so ClarityNet doesn't start.", out.getvalue())
                set_tray.assert_not_called()
            else:
                set_tray.assert_called_once_with(True)                  # its icon at sign-in, as the option says

    def test_second_start_hands_over_to_the_running_copy(self):
        with args_for("--every", "5", "--subnet", "10.0.0.0/24"), mock.patch.object(cli, "find_running", return_value=8765), \
                mock.patch.object(cli, "call", return_value={}) as call, mock.patch.object(cli.webbrowser, "open") as browser, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main()
        call.assert_called_once_with(8765, "/api/settings", {"every": 300})
        browser.assert_called_once_with("http://127.0.0.1:8765/")
        self.assertIn("already running", out.getvalue())
        self.assertIn("--subnet", out.getvalue())

    def test_second_start_passes_the_internet_check_on(self):
        with args_for("--internet", "off"), mock.patch.object(cli, "find_running", return_value=8765), \
                mock.patch.object(cli, "call", return_value={}) as call, mock.patch.object(cli.webbrowser, "open"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main()
        call.assert_called_once_with(8765, "/api/settings", {"internet": ""})
        self.assertIn("Settings changed there.", out.getvalue())

    def test_internet_option(self):
        self.assertEqual(cli.internet_type("Google"), "8.8.8.8")
        with self.assertRaisesRegex(argparse.ArgumentTypeError, "public IPv4"):
            cli.internet_type("192.168.1.1")
        target = support.SANDBOX / f"report-{self.id()}.html"
        with args_for("--demo", "--save", str(target), "--no-browser", "--internet", "cloudflare"), \
                mock.patch.object(scanner_mod.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            cli.main()
        self.assertIn('"target": "1.1.1.1"', target.read_text(encoding="utf-8"))       # it reached the scan

    def test_save_writes_a_standalone_report(self):
        target = support.SANDBOX / f"report-{self.id()}.html"
        with args_for("--demo", "--save", str(target), "--no-browser"), mock.patch.object(scanner_mod.time, "sleep"), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main()
        report = target.read_text(encoding="utf-8")
        self.assertTrue('"demo": true' in report)                       # the results are baked in
        self.assertFalse("const SNAPSHOT = null;" in report)
        self.assertIn("Saved", out.getvalue())

    def test_failed_save_exits_with_1(self):
        with args_for("--demo", "--save", str(support.SANDBOX / "never.html"), "--no-browser"), \
                mock.patch.object(Scanner, "_demo_scan", side_effect=ScanError("No network.")), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 1)
        self.assertFalse((support.SANDBOX / "never.html").exists())


class Ports(unittest.TestCase):
    """One copy at a time, on the port the person chose, never sharing a port with another program."""

    def serve(self, demo=False):
        dashboard = DashboardServer(0, Scanner(demo=demo, store=Store(None)))
        threading.Thread(target=dashboard.serve_forever, daemon=True).start()
        self.addCleanup(dashboard.server_close)
        self.addCleanup(dashboard.shutdown)
        return dashboard.server_address[1]

    def test_busy_port_is_not_shared(self):
        other = socket.socket()
        self.addCleanup(other.close)
        other.bind(("0.0.0.0", 0))
        other.listen()
        with self.assertRaises(OSError):
            DashboardServer(other.getsockname()[1], Scanner(store=Store(None)))

    def test_finds_running_copy_on_its_port_or_the_recorded_one(self):
        running_file(self)
        port, nobody = self.serve(), support.free_port()
        self.assertEqual(cli.find_running(port), port)
        self.assertIsNone(cli.find_running(nobody))                   # nothing there, nothing written down
        cli.remember_port(port, "key")                                  # it moved: the usual port was busy
        self.assertEqual(cli.find_running(nobody), port)

    def test_demo_copy_does_not_count(self):
        running_file(self)
        self.assertIsNone(cli.find_running(self.serve(demo=True)))


class StartAndStop(unittest.TestCase):
    """cli.main serving for real (scans faked), then Quit from the dashboard."""

    def run_main(self, *argv):
        """Start cli.main in the background; return (its port, the output so far, its thread). A server listens on
        this computer only (the default, every address, would make Windows ask about its firewall)."""
        out = io.StringIO()
        if "--server" in argv and "--listen" not in argv:
            argv += ("--listen", "127.0.0.1")

        def main():
            with args_for(*argv), contextlib.redirect_stdout(out):
                cli.main()
        thread = threading.Thread(target=main, daemon=True)
        thread.start()
        for _ in range(100):
            line = next((text for text in out.getvalue().splitlines() if "Dashboard:" in text), "")
            if line:
                return int(line.rsplit(":", 1)[1].strip("/")), out, thread
            time.sleep(0.05)
        self.fail("the dashboard did not start: " + out.getvalue())

    def quit(self, port, thread):
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/quit", data=b"{}",
                                         headers={"X-ClarityNet": "1", "Content-Type": "application/json"})
        urllib.request.urlopen(request, timeout=5).close()
        thread.join(10)
        self.assertFalse(thread.is_alive())

    def setUp(self):
        self.addCleanup(log.set_mode, False, False)
        self.addCleanup(vendors.set_data_dir, vendors.cache_dir())
        self.data = support.SANDBOX / f"data-{self.id()}"                       # its own auth.json and sessions.json
        vendors.set_data_dir(self.data)
        self.running = running_file(self)
        self.store_file = support.SANDBOX / f"devices-{self.id()}.json"
        self.tray, self.browser = mock.Mock(), mock.Mock()
        self.stops = []                                                         # what a signal would call
        for patch in (mock.patch.object(cli, "find_running", return_value=None), mock.patch.object(Scanner, "start"),
                      mock.patch.object(Scanner, "schedule"), mock.patch.object(Scanner, "listen"),   # no real port 67
                      mock.patch.object(cli, "Tray", self.tray), mock.patch.object(cli.webbrowser, "open", self.browser),
                      mock.patch.object(cli, "store_file", return_value=self.store_file),
                      mock.patch.object(cli, "stop_on_signals", side_effect=lambda stop, reload=None: self.stops.append(stop))):   # signals reach the main thread only
            patch.start()
            self.addCleanup(patch.stop)

    def state(self, port):
        return cli.call(port, "/api/state")

    def stop_with_a_signal(self, thread):
        """Stop the way a signal would: through the stop cli.main gave stop_on_signals (after "Dashboard:")."""
        for _ in range(100):
            if self.stops:
                break
            time.sleep(0.02)
        self.stops[0]()
        thread.join(5)
        self.assertFalse(thread.is_alive())

    def test_no_update_check_reaches_the_updater(self):
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_UPDATES": "off"}), mock.patch.object(cli, "Updater", wraps=cli.Updater) as made:
            port, _, thread = self.run_main("--no-update-check", "--no-browser", "--port", str(support.free_port()))
            self.quit(port, thread)
        self.assertEqual(made.call_args[1]["checks"], False)
        self.assertEqual(made.call_args[1]["locked"], False)

    def test_serves_writes_down_its_port_and_cleans_up(self):
        port, _, thread = self.run_main("--no-browser", "--port", str(support.free_port()))
        written = json.loads(self.running.read_text(encoding="utf-8"))
        self.assertEqual((written["port"], len(written["key"]) >= 40), (port, True))
        if os.name == "posix":
            self.assertEqual(self.running.stat().st_mode & 0o777, 0o600)          # only this user reads the key
        self.quit(port, thread)
        self.assertFalse(self.running.exists())

    def test_desktop_start_is_unchanged(self):
        port, _, thread = self.run_main("--port", str(support.free_port()))
        self.tray.return_value.start.assert_called_once_with()                    # the tray icon
        for _ in range(40):                                                       # and the page, half a second later
            if self.browser.called:
                break
            time.sleep(0.05)
        self.browser.assert_called_once_with(f"http://127.0.0.1:{port}/")
        self.assertEqual(self.stops, [])                                          # Ctrl+C works as it always did
        state = self.state(port)
        self.assertEqual((state["server"], "listen" in state, state["settings"]["every"]), (False, False, 0))
        self.assertEqual((state["boot"]["state"], state["boot"]["port"]), ("off", port))      # Settings > General > Server mode
        self.quit(port, thread)
        self.tray.return_value.stop.assert_called_once_with()

    def test_server_has_no_tray_or_browser_and_scans_every_5_minutes(self):
        port, out, thread = self.run_main("--server", "--port", str(support.free_port()))
        self.tray.assert_not_called()
        time.sleep(0.6)
        self.browser.assert_not_called()
        state = self.state(port)
        self.assertEqual((state["server"], state["listen"], state["startup"]), (True, f"http://127.0.0.1:{port}/", None))
        self.assertEqual(state["settings"]["every"], 300)
        self.assertEqual(json.loads(self.store_file.read_text(encoding="utf-8"))["settings"]["every"], 300)   # remembered
        self.assertIn("INFO  ClarityNet scans every 5 min and writes one line for each scan.", out.getvalue())
        self.assertIn("INFO  To stop it, press Ctrl+C in this window, or run claritynet --quit in another terminal.", out.getvalue())
        refused = urllib.request.Request(f"http://127.0.0.1:{port}/api/quit", data=b"{}",
                                         headers={"X-ClarityNet": "1", "Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as answer:                 # a browser can't stop a server
            urllib.request.urlopen(refused, timeout=5)
        self.assertEqual(answer.exception.code, 401)
        answer.exception.close()
        self.assertIsNotNone(cli.call(port, "/api/quit", {}))                     # the command line on this computer can
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertFalse(self.running.exists())
        self.assertIn("Stopped, data saved.", out.getvalue())

    def test_server_keeps_a_chosen_interval(self):
        self.store_file.write_text(json.dumps({"settings": {"every": 900}}), encoding="utf-8")
        port, _, thread = self.run_main("--server", "--port", str(support.free_port()))
        self.assertEqual(self.state(port)["settings"]["every"], 900)
        cli.call(port, "/api/quit", {})
        thread.join(10)

    def test_server_stops_cleanly_on_a_signal(self):
        port, out, thread = self.run_main("--server", "--demo", "--port", str(support.free_port()))
        self.stop_with_a_signal(thread)                                         # SIGTERM from Docker and systemd
        self.assertFalse(port_open(port))
        self.assertIn("Stopped, data saved.", out.getvalue())

    def test_server_demo_works(self):
        port, out, thread = self.run_main("--server", "--demo", "--port", str(support.free_port()))
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as page:
            self.assertIn(b'"kind": "setup"', page.read())                       # its password lives in memory only
        self.assertIn("WARN  First start: open http://127.0.0.1:", out.getvalue())
        self.assertIn("INFO  Data: sample devices, in memory only. Nothing is saved.", out.getvalue())
        self.assertNotIn("Data folder", out.getvalue())                         # it would name the real folder
        self.stop_with_a_signal(thread)                                         # Ctrl+C
        self.assertFalse((self.data / "auth.json").exists())

    def test_server_demo_never_writes_the_data_folder(self):
        # The owner password, two-step, family view, a token, metrics, an alert channel and MQTT, all in memory.
        port, _, thread = self.run_main("--server", "--demo", "--port", str(support.free_port()))
        before = sorted(p.name for p in self.data.glob("*")) if self.data.exists() else []
        jar = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())

        def post(path, body):
            request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode(), {"X-ClarityNet": "1"})
            with jar.open(request, timeout=10) as answer:
                return json.loads(answer.read() or b"{}")
        password = "plum-vivid-otter-canal"
        with mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)):
            post("/api/setup", {"password": password})                          # from this computer: no setup code
            post("/api/viewer", {"password": "amber-tiger-lemon-sofa", "current": password})
            secret = post("/api/two-step", {"action": "begin", "current": password})["secret"]
            code = auth.totp(base64.b32decode(secret + "=" * (-len(secret) % 8)), int(time.time()) // 30)
            post("/api/two-step", {"action": "confirm", "code": code})
            post("/api/tokens/new", {"name": "grafana", "rights": "read", "days": 30, "current": password})
            post("/api/settings", {"metrics": True})
            post("/api/channels", {"action": "add", "kind": "ntfy", "topic": "claritynet-demo-test-topic"})
            post("/api/integrations", {"action": "save", "mqtt": {"on": False, "host": "10.0.0.9"}})
        self.stop_with_a_signal(thread)
        self.assertEqual(sorted(p.name for p in self.data.glob("*")) if self.data.exists() else [], before)

    def test_busy_port_moves_and_says_so(self):
        other = socket.socket()
        self.addCleanup(other.close)
        other.bind(("127.0.0.1", 0))
        other.listen()
        busy = other.getsockname()[1]
        port, out, thread = self.run_main("--port", str(busy))
        self.assertNotEqual(port, busy)
        self.assertIn(f"Port {busy} is used by another program", out.getvalue())
        self.quit(port, thread)

    def test_demo_is_not_written_down(self):
        port, _, thread = self.run_main("--demo", "--port", str(support.free_port()))
        self.assertFalse(self.running.exists())
        self.quit(port, thread)


    def test_state_names_the_variables_used_never_their_values(self):
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_INTERNET": "google", "CLARITYNET_EVERY": "15"}):
            port, out, thread = self.run_main("--server", "--port", str(support.free_port()))
            state = self.state(port)
            cli.call(port, "/api/quit", {})
            thread.join(10)
        self.assertEqual((state["env"], state["settings"]["every"], state["settings"]["internet"]), (["EVERY", "INTERNET"], 900, "8.8.8.8"))
        self.assertIn("INFO  Settings from the environment: EVERY, INTERNET", out.getvalue())
        self.assertNotIn("google", out.getvalue())

    def test_quiet_server_logs_only_problems(self):
        out, port = io.StringIO(), support.free_port()
        with mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)):
            auth.write_password(self.data / "auth.json", "plum-vivid-otter-canal")   # set up before: no setup code to show

        def main():
            with args_for("--server", "--quiet", "--listen", "127.0.0.1", "--port", str(port)), contextlib.redirect_stdout(out):
                cli.main()
        thread = threading.Thread(target=main, daemon=True)
        thread.start()
        for _ in range(100):                                                    # no "Dashboard:" line to wait for
            if self.running.exists():
                break
            time.sleep(0.05)
        self.assertIsNotNone(cli.call(port, "/api/quit", {}))
        thread.join(10)
        self.assertEqual(out.getvalue(), "")                                    # all went well: nothing to say

    def test_first_start_shows_the_setup_code(self):
        port, out, thread = self.run_main("--server", "--port", str(support.free_port()))
        cli.call(port, "/api/quit", {})
        thread.join(10)
        self.assertRegex(out.getvalue(), rf"WARN  First start: open http://127\.0\.0\.1:{port} and enter the setup code [2-9A-HJ-NP-Z]{{4}}-[2-9A-HJ-NP-Z]{{4}}\n")
        self.assertNotIn("no setup code needed", out.getvalue())               # it listens on 127.0.0.1 already

    def test_first_start_on_every_address_also_names_this_computer(self):
        # People on the server itself often open the network address, which asks for the code: name 127.0.0.1 too.
        server = mock.Mock(listen="0.0.0.0", tls=None, server_address=("0.0.0.0", 8799), proxied=lambda ip: False)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.show_setup(auth.Auth(None), server, "http://192.168.1.4:8799")
        self.assertRegex(out.getvalue(), r"WARN  First start: open http://192\.168\.1\.4:8799 and enter the setup code \S+\n"
                                         r".*WARN  On this computer, open http://127\.0\.0\.1:8799 instead\. No setup code is needed there\.\n")
        for listen, tls, proxied in (("192.168.1.4", None, False), ("0.0.0.0", ("c", "k"), False), ("0.0.0.0", None, True)):
            server = mock.Mock(listen=listen, tls=tls, server_address=(listen, 8799), proxied=lambda ip, p=proxied: p)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.show_setup(auth.Auth(None), server, "http://192.168.1.4:8799")
            self.assertNotIn("On this computer", out.getvalue(), listen)       # 127.0.0.1 would not work, or would need the code

    def test_broken_password_file_stops_the_start(self):
        self.data.mkdir(parents=True, exist_ok=True)
        (self.data / "auth.json").write_text("{broken", encoding="utf-8")
        with args_for("--server", "--port", str(support.free_port())), contextlib.redirect_stdout(io.StringIO()) as out, \
                self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("ERROR  Can't read the password file", out.getvalue())
        self.assertIn("--set-password", out.getvalue())

    def test_sessions_are_saved_at_stop(self):
        with mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)):
            auth.write_password(self.data / "auth.json", "plum-vivid-otter-canal")
            port, _, thread = self.run_main("--server", "--port", str(support.free_port()))
            login = urllib.request.Request(f"http://127.0.0.1:{port}/api/login", data=b'{"password": "plum-vivid-otter-canal"}',
                                           headers={"X-ClarityNet": "1", "Content-Type": "application/json"})
            with urllib.request.urlopen(login, timeout=5) as answer:
                cookie = answer.headers["Set-Cookie"].split(";")[0]
        with mock.patch.object(auth, "private_write", wraps=auth.private_write) as write:
            poll = urllib.request.Request(f"http://127.0.0.1:{port}/api/state", headers={"X-ClarityNet": "1", "Cookie": cookie})
            urllib.request.urlopen(poll, timeout=5).close()
            cli.call(port, "/api/quit", {})
            thread.join(10)
        self.assertEqual([call.args[0].name for call in write.call_args_list], ["sessions.json"])   # last-used times, once at stop

    def test_server_log_lines(self):
        port = support.free_port()
        _, out, thread = self.run_main("--server", "--host-name", "nas.home", "--port", str(port))
        state = self.state(port)
        cli.call(port, "/api/quit", {})
        thread.join(10)
        lines = out.getvalue().splitlines()
        for line in lines:
            self.assertRegex(line, r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  (INFO|WARN|ERROR)  \S")
        text = "\n".join(lines)
        for part in (f"ClarityNet {claritynet.version_text()} started in server mode", "Data folder: ",
                     f"INFO  Dashboard: http://nas.home:{port}\n", f"INFO  Dashboard: http://127.0.0.1:{port}\n", "Stopped, data saved."):
            self.assertIn(part, text + "\n")
        self.assertEqual(state["addresses"], [f"http://nas.home:{port}", f"http://127.0.0.1:{port}"])     # Settings > About


def port_open(port):
    with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.5):
        return True
    return False


class Passwords(unittest.TestCase):
    """--set-password and --password-file."""

    def setUp(self):
        for patcher in (mock.patch.object(auth, "SCRYPT", (2 ** 10, 8, 1)), mock.patch.object(cli.sys.stdin, "isatty", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(vendors.set_data_dir, vendors.cache_dir())
        self.addCleanup(log.set_mode, False, False)
        self.data = support.SANDBOX / f"data-{self.id()}"
        vendors.set_data_dir(self.data)

    def set_password(self, *typed, flags=()):
        with args_for("--set-password", *flags), mock.patch.object(cli.getpass, "getpass", side_effect=typed), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main()
        return stop.exception.code, out.getvalue()

    def two_step_on(self):
        """The owner with two-step verification on and a family password; returns a session that is signed in."""
        owner = auth.Auth(self.data)
        owner.set("plum-vivid-otter-canal")
        with mock.patch.object(auth, "log"):
            secret = owner.two_step_begin()
            owner.two_step_confirm(auth.totp(base64.b32decode(secret), int(time.time() // 30)), "127.0.0.1")
            owner.set_viewer("kettle-meadow-lantern-pebble", "127.0.0.1")
        return owner.sessions.start(True)

    def test_set_password_keeps_two_step_and_reset_two_step_turns_it_off(self):
        token = self.two_step_on()
        time.sleep(0.01)
        self.assertEqual(self.set_password("a brand new pass phrase", "a brand new pass phrase")[0], 0)
        self.assertEqual(auth.Auth(self.data).status(), {"family": True, "two_step": {"on": True, "left": 10}})
        code, out = self.set_password("another new pass phrase", "another new pass phrase", flags=("--reset-two-step",))
        self.assertEqual(code, 0)
        self.assertIn("Two-step verification is off. Every device is signed out", out)
        owner = auth.Auth(self.data)
        self.assertEqual(owner.status(), {"family": True, "two_step": {"on": False, "left": 0}})
        self.assertIsNone(owner.check(token))
        self.assertEqual(owner.login("another new pass phrase", True, "127.0.0.1")[0], "owner")     # no code asked
        self.assertEqual([e["event"] for e in owner.security.page()[0]][1:3], ["two_step_off", "password_reset"])

    def test_set_password_refuses_the_family_password(self):
        self.two_step_on()
        code, out = self.set_password("kettle-meadow-lantern-pebble", "kettle-meadow-lantern-pebble")
        self.assertEqual(code, 1)
        self.assertIn("Pick a different password from the family one. Nothing changed.", out)

    def test_reset_two_step_goes_with_set_password(self):
        with args_for("--reset-two-step"), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--reset-two-step goes with --set-password.", err.getvalue())

    def test_set_password_asks_twice_and_saves_a_hash(self):
        self.assertEqual(self.set_password("plum-vivid-otter-canal", "plum-vivid-otter-canal"), (0, mock.ANY))
        stored = (self.data / "auth.json").read_text(encoding="utf-8")
        self.assertNotIn("plum", stored)
        self.assertTrue(auth.Auth(self.data).login("plum-vivid-otter-canal", True, "127.0.0.1"))

    def test_set_password_signs_every_device_out(self):
        owner = auth.Auth(self.data)
        owner.set("plum-vivid-otter-canal")
        token = owner.sessions.start(True)
        time.sleep(0.01)
        code, out = self.set_password("a brand new pass phrase", "a brand new pass phrase")
        self.assertEqual(code, 0)
        self.assertIn("Every device is signed out", out)
        self.assertIsNone(auth.Auth(self.data).check(token))                     # at the next start, or within seconds
        self.assertEqual([(e["event"], e["who"]) for e in auth.Auth(self.data).security.page()[0]], [("password_reset", "command line")])

    def test_set_password_refusals_change_nothing(self):
        for typed, said in ((("plum-vivid-otter-canal", "plum-vivid-otter-cana1"), "not the same"),
                            (("too short", "too short"), "at least 15")):
            code, out = self.set_password(*typed)
            self.assertEqual(code, 1)
            self.assertIn(said, out)
            self.assertIn("Nothing changed.", out)
        self.assertFalse((self.data / "auth.json").exists())

    def test_set_password_in_docker_uses_the_data_folder_of_the_image(self):
        """docker exec -it claritynet claritynet --set-password: no --data, only the image's variables (Dockerfile)."""
        folder = support.SANDBOX / f"docker-{self.id()}"
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_DATA": str(folder), "CLARITYNET_INSTALL": "docker"}):
            code, out = self.set_password("plum-vivid-otter-canal", "plum-vivid-otter-canal")
        self.assertEqual(code, 0)
        self.assertTrue(auth.Auth(folder).login("plum-vivid-otter-canal", True, "127.0.0.1"))
        self.assertFalse((self.data / "auth.json").exists())

    def test_set_password_needs_a_terminal(self):
        with mock.patch.object(cli.sys.stdin, "isatty", return_value=False), mock.patch.object(cli.getpass, "getpass") as asked:
            code, out = self.set_password()
        asked.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("docker exec -it claritynet claritynet --set-password", out)

    def test_password_file_sets_once_then_is_ignored(self):
        secret = support.SANDBOX / f"secret-{self.id()}"
        secret.write_text("plum-vivid-otter-canal\n", encoding="utf-8")         # Docker secrets often end with a newline
        owner = auth.Auth(self.data)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.password_from_file(owner, str(secret))
        self.assertTrue(owner.login("plum-vivid-otter-canal", True, "127.0.0.1"))
        self.assertIn("INFO  Owner password set from the password file.", out.getvalue())
        self.assertEqual([(e["event"], e["who"]) for e in owner.security.page()[0]][-1], ("setup", "command line"))
        secret.write_text("another long pass phrase\n", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            cli.password_from_file(auth.Auth(self.data), str(secret))
        self.assertIn("WARN  Password file ignored: a password is already set. Use --set-password to change it.", out.getvalue())
        self.assertTrue(auth.Auth(self.data).login("plum-vivid-otter-canal", True, "127.0.0.1"))

    def test_bad_password_file_exits_2(self):
        secret = support.SANDBOX / f"secret-{self.id()}"
        secret.write_text("short\n", encoding="utf-8")
        for name in (str(secret), str(support.SANDBOX / "no-such-file")):
            with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
                cli.password_from_file(auth.Auth(None), name)
            self.assertEqual(stop.exception.code, 2)
            self.assertIn("ERROR", out.getvalue())
            self.assertNotIn("short\n", out.getvalue())

    def test_password_file_needs_server(self):
        with args_for("--password-file", "x"), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--password-file works only with --server.", err.getvalue())


class RestoreAndService(unittest.TestCase):
    """#51 --restore FILE [--replace], #46 --service on|off|status."""

    def setUp(self):
        self.addCleanup(vendors.set_data_dir, vendors.cache_dir())
        self.data = support.SANDBOX / f"data-{self.id()}"
        vendors.set_data_dir(self.data)
        laptop = Store(support.SANDBOX / f"laptop-{self.id()}.json")
        laptop.seen([support.found("00:04:0e:5a:1c:90", "192.168.1.1", gateway=True), support.found("00:11:22:33:44:01")],
                    1_000_000, "00:04:0e:5a:1c:90", support.NET)
        laptop.update("00:11:22:33:44:01", {"label": "NAS"})
        self.file = support.SANDBOX / f"backup-{self.id()}.json"
        self.file.write_text(laptop.export(), encoding="utf-8")
        running_file(self)

    def main(self, *argv, running=None):
        with args_for(*argv), mock.patch.object(cli, "find_running", return_value=running), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main()
        return stop.exception.code, out.getvalue()

    def test_restore_adds_or_replaces(self):
        here = Store(self.data / "devices.json")
        here.update("k", {"label": "Kept"})
        code, out = self.main("--restore", str(self.file))
        self.assertEqual(code, 0)
        self.assertIn("Restored 2 devices on 1 network (added to what was here). Settings stayed as they were.", out)
        again = Store(self.data / "devices.json").load()
        self.assertEqual(again.devices["00:11:22:33:44:01"]["label"], "NAS")
        self.assertEqual(again.devices["k"]["label"], "Kept")                    # named here before any scan: kept
        code, out = self.main("--restore", str(self.file), "--replace")
        self.assertIn("(replaced everything)", out)
        self.assertNotIn("k", Store(self.data / "devices.json").load().devices)

    def test_restore_refusals_change_nothing(self):
        broken = support.SANDBOX / f"broken-{self.id()}.json"
        for text, said in (("{nope", "isn't a ClarityNet backup"), ('{"version": 7}', "newer ClarityNet")):
            broken.write_text(text, encoding="utf-8")
            self.assertEqual(self.main("--restore", str(broken)), (1, mock.ANY))
            self.assertIn(said, self.main("--restore", str(broken))[1])
        self.assertIn("Can't read", self.main("--restore", str(support.SANDBOX / "no-such-file.json"))[1])
        code, out = self.main("--restore", str(self.file), running=8765)
        self.assertEqual(code, 1)
        self.assertIn("ClarityNet is running. Stop it first", out)
        self.assertFalse((self.data / "devices.json").exists())
        with args_for("--replace"), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("--replace goes with --restore FILE.", err.getvalue())

    def test_sudo_with_the_service_uses_its_data(self):
        folder = support.SANDBOX / f"service-data-{self.id()}"
        with mock.patch.object(cli, "SERVICE_DATA", str(folder)), mock.patch.object(cli, "service_installed", return_value=True), \
                mock.patch.object(cli, "as_root", return_value=True):
            code, out = self.main("--restore", str(self.file))
        self.assertEqual(code, 0)
        self.assertIn(f"For the ClarityNet service ({folder}).", out)
        self.assertEqual(Store(folder / "devices.json").load().devices["00:11:22:33:44:01"]["label"], "NAS")

    def test_updates_for_the_service_go_through_its_helper(self):
        """#21: --update --service-update (systemd starts it as root) and sudo claritynet --update on a computer with the
        service run the helper, in its own folder; without sudo it says how."""
        folder = support.SANDBOX / f"helper-{self.id()}"
        with mock.patch.object(cli, "SERVICE_CACHE", str(folder)), mock.patch.object(cli, "as_root", return_value=True), \
                mock.patch.object(cli, "service_update", return_value=0) as helper, mock.patch.object(cli, "set_mode"):
            self.assertEqual(self.main("--update", "--service-update")[0], 0)
            helper.assert_called_once_with(asked=False)                   # started by systemd: the request or the night decides
            self.assertEqual(vendors.cache_dir(), folder.resolve())       # never the service's own folder
            with mock.patch.object(cli, "service_installed", return_value=True):
                code, out = self.main("--update")
            self.assertEqual(helper.call_args, mock.call(asked=True))     # sudo claritynet --update: install now
            self.assertIn("For the ClarityNet service", out)
        with mock.patch.object(cli, "as_root", return_value=False), mock.patch.object(cli, "service_installed", return_value=True), \
                mock.patch.object(cli, "service_update") as helper:
            code, out = self.main("--update")
            self.assertEqual(code, 0)
            self.assertIn("To update it now: sudo claritynet --update", out)
            self.assertEqual(self.main("--update", "--service-update")[0], 1)
        helper.assert_not_called()

    def test_service_commands(self):
        linux = mock.patch.object(cli, "SYSTEM", "Linux")
        linux.start()
        self.addCleanup(linux.stop)
        with mock.patch.object(cli, "set_service", return_value=["Done.", "See the setup code with: journalctl -u claritynet"]) as service:
            code, out = self.main("--service", "on", "--port", "9000")
        self.assertEqual(service.call_args.args[:3], (True, 9000, None))
        self.assertEqual((code, out), (0, "\n  Done.\n  See the setup code with: journalctl -u claritynet\n\n"))
        with mock.patch.object(cli, "set_service", side_effect=ScanError("Run this with sudo.")):
            self.assertEqual(self.main("--service", "off"), (1, "\n  Run this with sudo.\n\n"))
        for code in (2, 3):                                                # the desktop app reads only the exit code
            with mock.patch.object(cli, "set_service", side_effect=cli.ServiceFailed(code)):
                self.assertEqual(self.main("--service", "on"), (code, f"\n  {cli.SERVICE_EXIT[code]}\n\n"))
        for running, exit_code in ((True, 0), (False, 1)):
            with mock.patch.object(cli, "service_status", return_value=(["ClarityNet service: x"], running)):
                self.assertEqual(self.main("--service", "status")[0], exit_code)

    def test_windows_and_macos_stop_the_running_copy_once_the_server_is_ready(self):
        """#47: one copy at a time: the one that runs stops (and saves) when set_service is ready to start the server;
        turning off stops only a server, never the desktop app that asked."""
        steps, states = [], {8765: {"devices": [], "server": False}, 9000: {"devices": [], "server": True}}

        def set_service(on, port, user, stop):
            steps.append(("set", on, user))
            stop()
            return ["Done."]
        for patcher in (mock.patch.object(cli, "quit_running", side_effect=lambda port: steps.append(("quit", port))),
                        mock.patch.object(cli, "set_service", side_effect=set_service), mock.patch.object(cli, "as_admin", return_value=True),
                        mock.patch.object(cli, "call", side_effect=lambda port, path, data=None: states.get(port)),
                        mock.patch.object(cli, "port_answers", return_value=True)):
            patcher.start()
            self.addCleanup(patcher.stop)
        for system in ("Windows", "Darwin"):
            with mock.patch.object(cli, "SYSTEM", system):
                steps.clear()
                self.assertEqual(self.main("--service", "on", "--service-user", "PC\\Ann", running=8765), (0, "\n  Done.\n\n"))
                self.assertEqual(steps, [("set", True, "PC\\Ann"), ("quit", 8765)])
                steps.clear()
                self.assertEqual(self.main("--service", "off", running=8765)[0], 0)    # the desktop app: it stays
                self.assertEqual(steps, [("set", False, None)])
                steps.clear()
                self.main("--service", "off", running=9000)                           # a server: it saves and stops
                self.assertEqual(steps, [("set", False, None), ("quit", 9000)])
                with mock.patch.object(cli, "port_answers", return_value=False), mock.patch.object(cli.time, "sleep"), \
                        mock.patch.object(cli.time, "monotonic", side_effect=[0, 0, 30]):
                    code, out = self.main("--service", "on")
                self.assertEqual(code, 4)
                self.assertIn("It hasn't answered yet. Look again with: claritynet --service status", out)

    def test_windows_without_rights_asks_for_approval(self):
        """A normal terminal: --service runs again with administrator rights, for this person (--service-user, --data),
        and says how it went from the exit code. Turned on: the sign-in start goes here."""
        answers, asked, direct = [], [], mock.Mock()

        def elevate(cmd, deadline):
            asked.append(cmd)
            return answers.pop(0)
        start = support.SANDBOX / "appdata" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "ClarityNet.cmd"
        for patcher in (mock.patch.object(cli, "SYSTEM", "Windows"), mock.patch.object(cli, "as_admin", return_value=False),
                        mock.patch.object(cli, "elevate", side_effect=elevate), mock.patch.object(cli, "startup_file", return_value=start),
                        mock.patch.object(cli, "set_service", direct), mock.patch.object(cli, "boot_server", return_value=True),
                        mock.patch.object(cli, "switch_command", side_effect=lambda what, port: ["ClarityNet.exe", "--service", what, "--port", str(port)]),
                        mock.patch.object(cli, "windows_user", return_value="PC\\Ann"), mock.patch.object(actions_mod, "local_ip", return_value="192.168.1.20"),
                        mock.patch.object(cli, "start_tray"), mock.patch.object(actions_mod, "SYSTEM", "Windows")):
            patcher.start()
            self.addCleanup(patcher.stop)
        start.parent.mkdir(parents=True, exist_ok=True)
        start.write_text("@start", encoding="utf-8")
        answers[:] = [0]
        code, out = self.main("--service", "on", "--port", "9000")
        self.assertEqual((code, asked[-1]), (0, ["ClarityNet.exe", "--service", "on", "--port", "9000"]))
        self.assertIn("Windows may ask for approval.", out)
        self.assertIn("Turned off the start at sign-in, because server mode replaces it.", out)
        self.assertIn("It runs as PC\\Ann (no password stored), with your data in " + str(self.data) + ".", out)
        self.assertIn('"--tray" "--data"', start.read_text(encoding="utf-8"))      # in its place: the server's icon
        cli.start_tray.assert_called_once_with()
        for answer, said in ((cli.CANCELLED, "Not turned off. Windows approval was not given."), (None, "No approval was given."),
                             (2, cli.SERVICE_EXIT[2]), (4, cli.SERVICE_EXIT[4])):
            answers[:] = [answer]
            code, out = self.main("--service", "off")
            self.assertEqual(code, 1 if answer is None else answer)
            self.assertIn(said, out)
        direct.assert_not_called()
        with mock.patch.object(cli, "boot_server", return_value=False):
            self.assertEqual(self.main("--service", "off"), (0, "\n  Server mode is not on.\n\n"))   # nothing to ask for

    def test_service_user_and_data(self):
        """--data with --service: that folder is read (running.json), never made or written."""
        folder = support.SANDBOX / f"never-made-{self.id()}"
        with mock.patch.object(cli, "service", return_value=0) as service:
            self.assertEqual(self.main("--service", "on", "--data", str(folder), "--service-user", "PC\\Ann")[0], 0)
        service.assert_called_once_with("on", 8765, "PC\\Ann")
        self.assertEqual(vendors.cache_dir(), folder.resolve())
        self.assertFalse(folder.exists())
        for argv in (("--service-user", "PC\\Ann"), ("--service", "status", "--service-user", "PC\\Ann")):
            with args_for(*argv), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                cli.main()
            self.assertEqual(stop.exception.code, 2)
            self.assertIn("--service-user goes with --service on or off.", err.getvalue())


class ServerOptions(unittest.TestCase):
    def test_options_that_dont_go_with_server_exit_2(self):
        for argv, message in ((("--every", "0"), "Pick 1, 5 or 15 in server mode."), (("--save", "x.html"), "--save doesn't work with --server."),
                              (("--startup", "on"), "--startup doesn't work"), (("--update",), "--update doesn't work")):
            with args_for("--server", *argv), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                cli.main()
            self.assertEqual(stop.exception.code, 2, argv)
            self.assertIn(message, err.getvalue())

    def test_second_server_prints_the_running_address(self):
        with args_for("--server"), mock.patch.object(cli, "find_running", return_value=8765), \
                mock.patch.object(cli.webbrowser, "open") as browser, contextlib.redirect_stdout(io.StringIO()) as out:
            cli.main()                                                          # returns: exit code 0
        browser.assert_not_called()
        self.assertIn("already running: http://127.0.0.1:8765/", out.getvalue())

    def test_the_command_line_speaks_https_to_a_copy_with_a_certificate(self):
        running_file(self)
        cli.remember_port(8765, "secret", tls=True)
        sent = []
        with mock.patch.object(cli.urllib.request, "urlopen", side_effect=lambda request, timeout, context: sent.append((request, context)) or io.BytesIO(b"{}")):
            cli.call(8765, "/api/quit", {})
            cli.call(9000, "/api/state")
        (mine, context), (other, none) = sent
        self.assertEqual((mine.full_url, other.full_url, none), ("https://127.0.0.1:8765/api/quit", "http://127.0.0.1:9000/api/state", None))
        self.assertEqual(context.verify_mode, cli.ssl.CERT_NONE)                # its certificate names the server, not 127.0.0.1

    def test_the_key_goes_only_to_the_copy_that_wrote_it(self):
        running_file(self)
        cli.remember_port(8765, "secret")
        sent = []
        with mock.patch.object(cli.urllib.request, "urlopen", side_effect=lambda request, timeout, context: sent.append(request) or io.BytesIO(b"{}")):
            cli.call(8765, "/api/quit", {})
            cli.call(9000, "/api/state")
        self.assertEqual([request.get_header("X-claritynet-key") for request in sent], ["secret", None])

    @unittest.skipUnless(os.name == "posix", "SIGTERM is how Docker and systemd stop a program on Linux and macOS")
    def test_sigterm_saves_and_exits_0(self):
        """A real child process: a server (scans faked) gets SIGTERM, writes devices.json and running.json goes."""
        home = support.SANDBOX / f"child-{self.id()}"
        env = dict(os.environ, **{name: str(home / name.lower()) for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME", "USERPROFILE")})
        code = (f"import sys; sys.path.insert(0, {str(Path(cli.__file__).parents[1])!r})\n"
                "from unittest import mock\n"
                "from claritynet import cli, scanner\n"
                "def scan(self):\n"
                "    self.network = {'cidr': '192.168.1.0/24', 'id': '00:04:0e:5a:1c:90', 'router': '00:04:0e:5a:1c:90'}\n"
                "    return [{'ip': '192.168.1.9', 'mac': '00:11:32:d4:90:6a', 'host': 'nas.lan', 'vendor': '', 'ms': 1.0, 'ttl': 64,\n"
                "             'via': 'ping', 'responding': True, 'ports': [], 'self': False, 'gateway': False, 'link': ''}]\n"
                "mock.patch.object(scanner.Scanner, '_scan', scan).start()\n"
                "mock.patch.object(scanner.Scanner, 'listen').start()\n"
                "mock.patch.object(scanner.Scanner, 'plan_checks').start()\n"
                f"sys.argv = ['claritynet', '--server', '--listen', '127.0.0.1', '--no-update-check', '--port', '{support.free_port()}']\n"
                "cli.main()\n")
        child = subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        self.addCleanup(child.kill)
        lines = []
        for line in child.stdout:
            lines.append(line)
            if "Scan done:" in line:
                break
        self.assertIn("Scan done: 1 device, 0 new", "".join(lines))
        data = home / ("xdg_cache_home" if sys.platform != "darwin" else "home/Library/Caches") / "claritynet"
        self.assertTrue((data / "running.json").exists())
        child.send_signal(signal.SIGTERM)
        self.assertEqual(child.wait(5), 0)
        self.assertIn("00:11:32:d4:90:6a", (data / "devices.json").read_text(encoding="utf-8"))
        self.assertFalse((data / "running.json").exists())


class Signals(unittest.TestCase):
    def test_handlers_are_set_only_from_the_main_thread(self):
        """Python refuses signal handlers outside the main thread (macOS CI ran cli.main in a test thread)."""
        stop, problems = mock.Mock(), []

        def elsewhere():
            try:
                cli.stop_on_signals(stop)
            except ValueError as problem:
                problems.append(problem)
        before = signal.getsignal(signal.SIGINT)
        thread = threading.Thread(target=elsewhere)
        thread.start()
        thread.join(5)
        self.assertEqual((problems, signal.getsignal(signal.SIGINT)), ([], before))
        with mock.patch.object(cli.signal, "signal") as set_signal:
            cli.stop_on_signals(stop)
        names = [name for name in ("SIGTERM", "SIGINT", "SIGBREAK") if hasattr(signal, name)]
        self.assertEqual([call.args[0] for call in set_signal.call_args_list], [getattr(signal, name) for name in names])
        set_signal.call_args_list[0].args[1](signal.SIGTERM, None)
        stop.assert_called_once_with()

    @unittest.skipUnless(hasattr(signal, "SIGHUP"), "Windows has no SIGHUP; the regular look at the files covers it")
    def test_sighup_loads_the_certificate_again(self):
        reload = mock.Mock()
        with mock.patch.object(cli.signal, "signal") as set_signal, mock.patch.object(cli.threading, "Thread", support.FakeThread):
            cli.stop_on_signals(mock.Mock(), reload)
            hup = next(call.args[1] for call in set_signal.call_args_list if call.args[0] == signal.SIGHUP)
            hup(signal.SIGHUP, None)
        reload.assert_called_once_with(force=True)


class NetworkOptions(unittest.TestCase):
    """--listen, --allow-from and --host-name (#28), and a busy port in server mode."""

    def test_types(self):
        self.assertEqual([cli.listen_type(text) for text in ("0.0.0.0", "::", "[::1]", " 127.0.0.1 ")], ["0.0.0.0", "::", "::1", "127.0.0.1"])
        self.assertEqual([str(net) for net in cli.ranges_type("192.168.1.7/24, 10.0.0.5,fd00::/8")], ["192.168.1.0/24", "10.0.0.5/32", "fd00::/8"])
        self.assertEqual(cli.names_type("NAS.home., pi.local,[fe80::1],192.168.1.20"), ["nas.home", "pi.local", "fe80::1", "192.168.1.20"])
        for kind, bad, said in ((cli.listen_type, "my-nas", "isn't an address"), (cli.ranges_type, "192.168.1.0/24,home", "'home' isn't a network range"),
                                (cli.ranges_type, " , ", "at least one"), (cli.names_type, "http://nas.home", "Give the name only"),
                                (cli.names_type, "nas.home:8765", "Give the name only"), (cli.names_type, "-bad-.home", "isn't a name")):
            with self.assertRaisesRegex(argparse.ArgumentTypeError, said):
                kind(bad)

    def test_variables(self):
        args, used = options(LISTEN="::", ALLOW_FROM="192.168.1.0/24", HOST_NAME="nas.home")
        self.assertEqual((args.listen, [str(n) for n in args.allow_from], args.host_name, used),
                         ("::", ["192.168.1.0/24"], ["nas.home"], ["LISTEN", "ALLOW_FROM", "HOST_NAME"]))

    def test_network_options_need_server(self):
        for argv in (("--listen", "0.0.0.0"), ("--allow-from", "192.168.1.0/24"), ("--host-name", "nas.home"),
                     ("--tls-cert", "c.pem", "--tls-key", "k.pem"), ("--trusted-proxy", "127.0.0.1")):
            with args_for(*argv), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                cli.main()
            self.assertEqual(stop.exception.code, 2, argv)
            self.assertIn(f"{argv[0]} works only with --server.", err.getvalue())

    def test_server_listens_on_every_address_by_default(self):
        args = argparse.Namespace(server=True, listen=None, allow_from=None, host_name=None, tls_cert=None, trusted_proxy=None, port=8765)
        with mock.patch.object(cli, "DashboardServer") as made:
            cli.start_server(args, "scanner", "key", "auth")
        made.assert_called_once_with(8765, "scanner", key="key", auth="auth", listen="0.0.0.0", allow=None, names=(), tls=None, proxies=(), ingress=None)
        with mock.patch.object(cli, "DashboardServer") as made:
            cli.start_server(argparse.Namespace(server=False, port=8765), "scanner", "key", "auth")
        made.assert_called_once_with(8765, "scanner", key="key")                  # desktop: this computer only, no sign-in

    def test_busy_port_in_server_mode_exits_1(self):
        other = socket.socket()
        self.addCleanup(other.close)
        other.bind(("127.0.0.1", 0))
        other.listen()
        busy = other.getsockname()[1]
        args = argparse.Namespace(server=True, listen="127.0.0.1", allow_from=None, host_name=None, tls_cert=None, trusted_proxy=None, port=busy)
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.start_server(args, Scanner(store=Store(None), server=True), "key", auth.Auth(None))
        self.assertEqual(stop.exception.code, 1)
        self.assertIn(f"ERROR  Port {busy} is in use by another program. Pick another with --port.", out.getvalue())

    def test_certificate_and_key_go_together(self):
        for argv in (("--server", "--tls-cert", "c.pem"), ("--server", "--tls-key", "k.pem")):
            with args_for(*argv), contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                cli.main()
            self.assertEqual(stop.exception.code, 2, argv)
            self.assertIn("--tls-cert and --tls-key go together: give both.", err.getvalue())
        args, used = options(TLS_CERT="/certs/c.pem", TLS_KEY="/certs/k.pem", TRUSTED_PROXY="127.0.0.1, 172.17.0.0/16")
        self.assertEqual((args.tls_cert, args.tls_key, [str(n) for n in args.trusted_proxy], used),
                         ("/certs/c.pem", "/certs/k.pem", ["127.0.0.1/32", "172.17.0.0/16"], ["TLS_CERT", "TLS_KEY", "TRUSTED_PROXY"]))

    def test_a_certificate_that_cant_be_used_exits_2_with_one_line(self):
        tls = Path(__file__).with_name("tls")
        args = argparse.Namespace(server=True, listen="127.0.0.1", allow_from=None, host_name=None, port=support.free_port(),
                                  tls_cert=str(tls / "a-cert.pem"), tls_key=str(tls / "b-key.pem"), trusted_proxy=None)
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.start_server(args, Scanner(store=Store(None), server=True), "key", auth.Auth(None))
        self.assertEqual(stop.exception.code, 2)
        lines = out.getvalue().strip().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("ERROR  HTTPS can't start: The certificate", lines[0])
        args.tls_key = str(tls / "a-key.pem")
        made = cli.start_server(args, Scanner(store=Store(None), server=True), "key", auth.Auth(None))
        self.addCleanup(made.server_close)
        self.assertTrue(made.urls()[0].startswith("https://127.0.0.1:"))

    def test_an_address_this_computer_does_not_have(self):
        args = argparse.Namespace(server=True, listen="192.0.2.1", allow_from=None, host_name=None, tls_cert=None, trusted_proxy=None, port=support.free_port())
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.start_server(args, Scanner(store=Store(None), server=True), "key", auth.Auth(None))
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("ERROR  This computer has no address 192.0.2.1. Pick another with --listen.", out.getvalue())


def options(*argv, **env):
    """What the command line and these CLARITYNET_ variables give: (args, names used)."""
    parser, variables = cli.make_parser()
    args = parser.parse_args(argv)
    with mock.patch.dict(cli.os.environ, {cli.ENV + name: value for name, value in env.items()}, clear=True):
        return args, cli.from_env(parser, args, variables)


class Variables(unittest.TestCase):
    """Every option as a CLARITYNET_ variable: same checks as the flag, the flag wins."""

    def test_each_variable_sets_its_option(self):
        for name, text, dest, value in (("SERVER", "1", "server", True), ("PORT", "9000", "port", 9000), ("EVERY", "5", "every", 5),
                                        ("SUBNET", "10.0.0.7/24", "subnet", cli.subnet_type("10.0.0.0/24")),
                                        ("INTERNET", "cloudflare", "internet", "1.1.1.1"), ("DATA", "/srv/claritynet", "data", "/srv/claritynet"),
                                        ("UPDATES", "yes", "updates", "on"), ("UPDATE_CHECK", "off", "no_update_check", True),
                                        ("QUIET", "true", "quiet", True), ("SERVER", "0", "server", False)):
            args, used = options(**{name: text})
            self.assertEqual((getattr(args, dest), used), (value, [name]), name)

    def test_the_flag_wins_and_empty_is_unset(self):
        args, used = options("--port", "9001", "--every", "0", PORT="9000", EVERY="5", SUBNET="  ")
        self.assertEqual((args.port, args.every, args.subnet, used), (9001, 0, None, []))

    def test_a_wrong_value_names_the_variable_and_exits_2(self):
        for name, text, message in (("PORT", "70000", "CLARITYNET_PORT: pick a port from 1 to 65535."),
                                    ("PORT", "http", "CLARITYNET_PORT: 'http' isn't a port."),
                                    ("EVERY", "7", "CLARITYNET_EVERY: pick 0, 1, 5 or 15."),
                                    ("EVERY", "five", "CLARITYNET_EVERY: 'five' isn't a number."),
                                    ("SUBNET", "my wifi", "CLARITYNET_SUBNET: 'my wifi' isn't a network range."),
                                    ("SERVER", "maybe", "CLARITYNET_SERVER: use 1 to turn it on or 0 to turn it off."),
                                    ("UPDATES", "later", "CLARITYNET_UPDATES: pick on or off.")):
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
                options(**{name: text})
            self.assertEqual(stop.exception.code, 2, name)
            self.assertIn(message, err.getvalue())

    def test_server_variables_get_the_server_checks(self):
        with args_for(), mock.patch.dict(cli.os.environ, {"CLARITYNET_SERVER": "1", "CLARITYNET_EVERY": "0"}), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("Pick 1, 5 or 15 in server mode.", err.getvalue())

    def test_help_names_every_variable(self):
        text = cli.make_parser()[0].format_help()
        for name in ("SERVER=1", "PORT", "EVERY", "SUBNET", "INTERNET", "DATA", "UPDATES", "UPDATE_CHECK=off", "QUIET=1",
                     "LISTEN", "ALLOW_FROM", "HOST_NAME"):
            self.assertIn(f"[CLARITYNET_{name}]", text)

    def test_updates_variable_is_for_this_run_only(self):
        """As before: CLARITYNET_UPDATES locks the page's switch for this run and is not remembered."""
        with args_for("--demo", "--save", str(support.SANDBOX / f"r-{self.id()}.html"), "--no-browser"), \
                mock.patch.dict(cli.os.environ, {"CLARITYNET_UPDATES": "off"}), mock.patch.object(cli, "Updater") as made, \
                mock.patch.object(cli, "setting_changes", wraps=cli.setting_changes) as changes, \
                mock.patch.object(scanner_mod.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            cli.main()
        made.assert_not_called()                                                  # --save has no updater
        self.assertIsNone(changes.call_args[0][0].updates)


class HomeAssistantAddon(unittest.TestCase):
    """#49: the add-on's Configuration tab (options.json) and the Supervisor's address for its panel."""

    def addon(self, written, *argv, **env):
        """(args, names used) as the add-on starts: --data /data holds Home Assistant's options.json."""
        folder = support.SANDBOX / self.id()
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "options.json").write_text(json.dumps(written) if isinstance(written, dict) else written, encoding="utf-8")
        parser, variables = cli.make_parser()
        args = parser.parse_args(["--server", "--data", str(folder), *argv])
        with mock.patch.dict(cli.os.environ, {cli.ENV + name: value for name, value in env.items()}, clear=True):
            return args, cli.from_env(parser, args, variables) + cli.from_addon(parser, args, variables)

    def test_options_fill_what_nothing_else_set(self):
        args, used = self.addon({"scan_every": 15, "subnet": "192.168.4.0/24", "internet": "google"})
        self.assertEqual((args.every, str(args.subnet), args.internet, used), (15, "192.168.4.0/24", "8.8.8.8", ["EVERY", "SUBNET", "INTERNET"]))
        args, used = self.addon({"scan_every": 15, "internet": "off"}, "--every", "1", SUBNET="10.0.0.0/24")
        self.assertEqual((args.every, str(args.subnet), args.internet, used), (1, "10.0.0.0/24", "", ["SUBNET", "INTERNET"]))
        for broken in ("not json", "[1, 2]", {"subnet": ""}):
            self.assertEqual(self.addon(broken)[1], [], broken)

    def test_a_wrong_option_names_it_and_exits_2(self):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            self.addon({"scan_every": 7})
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("Add-on option scan_every: pick 0, 1, 5 or 15.", err.getvalue())

    def test_only_the_addon_reads_them_and_trusts_the_supervisor(self):
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_INSTALL": "docker"}), mock.patch.object(cli.socket, "gethostbyname") as look:
            self.assertIsNone(cli.supervisor())
        look.assert_not_called()
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_INSTALL": "home-assistant"}), \
                mock.patch.object(cli.socket, "gethostbyname", return_value="172.30.32.2") as look:
            self.assertEqual(cli.supervisor(), "172.30.32.2")
        look.assert_called_once_with("supervisor")
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_INSTALL": "home-assistant"}), \
                mock.patch.object(cli.socket, "gethostbyname", side_effect=socket.gaierror), mock.patch.object(cli, "log") as said:
            self.assertIsNone(cli.supervisor())
        said.assert_called_once_with("WARN", mock.ANY)
        self.assertIn("Supervisor's address is unknown", said.call_args[0][1])


class DataFolder(unittest.TestCase):
    """--data: every file in one folder, nothing in the usual one."""

    def setUp(self):
        self.addCleanup(vendors.set_data_dir, vendors.cache_dir())
        self.addCleanup(log.set_mode, False, False)
        self.usual = vendors.cache_dir()
        self.folder = support.SANDBOX / f"data-{self.id()}" / "new"

    def files(self, folder):
        return sorted(p.name for p in folder.rglob("*")) if folder.exists() else []

    def test_everything_goes_to_the_data_folder(self):
        """Also: cli.main in a thread (not the main one) sets no signal handler, which Python would refuse."""
        before = self.files(self.usual)
        for patch in (mock.patch.object(cli, "find_running", return_value=None), mock.patch.object(Scanner, "start"),
                      mock.patch.object(Scanner, "schedule"), mock.patch.object(Scanner, "listen")):
            patch.start()
            self.addCleanup(patch.stop)
        out = io.StringIO()

        def main():
            with args_for("--server", "--listen", "127.0.0.1", "--data", str(self.folder), "--port", str(support.free_port())), \
                    contextlib.redirect_stdout(out):
                cli.main()
        thread = threading.Thread(target=main, daemon=True)
        thread.start()
        for _ in range(400):                                                      # slow machines: up to 20 s
            if "Dashboard:" in out.getvalue():
                break
            time.sleep(0.05)
        self.assertEqual(self.files(self.folder), ["devices.json", "running.json"], out.getvalue())
        if os.name == "posix":
            self.assertEqual(self.folder.stat().st_mode & 0o777, 0o700)
        self.assertIn(f"Data folder: {self.folder.resolve()}", out.getvalue())
        self.assertIsNotNone(cli.call(cli.recorded_port(), "/api/quit", {}))      # the key from this folder's running.json
        thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.files(self.folder), ["devices.json"])
        self.assertEqual(self.files(self.usual), before)

    def test_a_folder_that_cant_be_written_exits_2(self):
        blocker = support.SANDBOX / f"file-{self.id()}"
        blocker.write_text("a file, not a folder", encoding="utf-8")
        with args_for("--data", str(blocker / "data")), contextlib.redirect_stderr(io.StringIO()) as err, \
                self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 2)
        self.assertRegex(err.getvalue(), r"^Can't write to .+: .+\.\n$")

    @unittest.skipUnless(os.name == "posix" and os.geteuid() != 0, "file modes; root may write anywhere")
    def test_a_read_only_folder_exits_2(self):
        self.folder.mkdir(parents=True)
        self.folder.chmod(0o500)
        self.addCleanup(self.folder.chmod, 0o700)
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_DATA": str(self.folder)}), args_for(), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual((stop.exception.code, err.getvalue()), (2, f"Can't write to {self.folder.resolve()}: permission denied.\n"))

    def test_two_copies_each_have_their_own_running_file(self):
        other = support.SANDBOX / f"data-{self.id()}" / "other"
        cli.use_data(str(self.folder))
        cli.remember_port(8765, "key-a")
        cli.use_data(str(other))
        self.assertIsNone(cli.recorded_port())                                    # copy B doesn't see copy A
        cli.remember_port(9000, "key-b")
        self.assertEqual(json.loads((self.folder / "running.json").read_text(encoding="utf-8"))["port"], 8765)

    def test_a_relative_folder_is_from_where_it_starts(self):
        with mock.patch.object(cli, "set_data_dir") as chosen:
            here = os.getcwd()
            os.chdir(support.SANDBOX)
            self.addCleanup(os.chdir, here)
            cli.use_data("rel-data")
        chosen.assert_called_once_with((support.SANDBOX / "rel-data").resolve())


class UpdateCommands(unittest.TestCase):
    def test_self_test_exits_with_its_result(self):
        with args_for("--self-test"), mock.patch.object(cli, "self_test", return_value=0), self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 0)

    def test_updates_option_is_remembered(self):
        args = argparse.Namespace(every=None, internet=None, updates="off")
        self.assertEqual(cli.setting_changes(args), {"updates": False})

    def test_quit_when_none_runs(self):
        with args_for("--quit"), mock.patch.object(cli, "find_running", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 0)
        self.assertIn("not running", out.getvalue())

    def test_quit_asks_the_running_copy_and_waits_for_its_port(self):
        with mock.patch.object(cli, "find_running", return_value=8765), mock.patch.object(cli, "call") as call, \
                mock.patch.object(cli, "port_answers", side_effect=[True, False, False]), mock.patch.object(cli.time, "sleep"), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.quit_running(8765), 0)
        call.assert_called_once_with(8765, "/api/quit", {})

    def test_update_asks_the_running_copy(self):
        current = {"update": {"latest": None, "problem": None}}
        with mock.patch.object(cli, "call", return_value=current), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.update_running(8765), 0)
        self.assertIn("You're using the latest version", out.getvalue())
        offer = {"update": {"latest": {"version": "1.2.0", "size": 2 << 20, "url": ""}, "can": True, "problem": None}}
        answers = [offer, {"version": "1.2.0"}, {"version": "1.2.0"}]
        with mock.patch.object(cli, "call", side_effect=lambda *a, **k: answers.pop(0) if len(a) < 3 or a[1] != "/api/update" or a[2]["action"] == "check" else {}), \
                mock.patch.object(cli.time, "sleep"), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.update_running(8765), 0)
        self.assertIn("Now 1.2.0.", out.getvalue())
        managed = {"update": {"latest": {"version": "1.2.0", "size": 1, "url": ""}, "can": False, "command": "pipx upgrade claritynet", "problem": None}}
        with mock.patch.object(cli, "call", return_value=managed), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.update_running(8765), 0)
        self.assertIn("Update with: pipx upgrade claritynet", out.getvalue())

    def test_update_from_a_source_checkout(self):
        with args_for("--update"), mock.patch.object(cli, "find_running", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(SystemExit) as stop:
            cli.main()
        self.assertEqual(stop.exception.code, 0)
        self.assertIn("Built from source", out.getvalue())

if __name__ == "__main__":
    unittest.main()
