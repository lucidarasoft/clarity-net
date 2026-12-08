# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""cli.py: options, --startup, --save, one copy at a time, ports, and a full start and stop."""

import argparse
import contextlib
import io
import json
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

import support
import claritynet
from claritynet import cli
from claritynet import scanner as scanner_mod
from claritynet.scanner import Scanner
from claritynet.server import DashboardServer
from claritynet.store import Store
from claritynet.system import ScanError


def args_for(*argv):
    return mock.patch.object(cli.sys, "argv", ["claritynet", *argv])


def running_file(test):
    """Point running.json at a file of this test's own."""
    patcher = mock.patch.object(cli, "RUNNING_FILE", support.SANDBOX / f"running-{test.id()}.json")
    patcher.start()
    test.addCleanup(patcher.stop)
    return cli.RUNNING_FILE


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
        with self.assertRaises(ValueError):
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
        cli.remember_port(port)                                         # it moved: the usual port was busy
        self.assertEqual(cli.find_running(nobody), port)

    def test_demo_copy_does_not_count(self):
        running_file(self)
        self.assertIsNone(cli.find_running(self.serve(demo=True)))


class StartAndStop(unittest.TestCase):
    """cli.main serving for real (scans faked), then Quit from the dashboard."""

    def run_main(self, *argv):
        """Start cli.main in the background; return (its port, the output so far, its thread)."""
        out = io.StringIO()

        def main():
            with args_for(*argv, "--no-browser"), contextlib.redirect_stdout(out):
                cli.main()
        thread = threading.Thread(target=main, daemon=True)
        thread.start()
        for _ in range(100):
            line = next((l for l in out.getvalue().splitlines() if "Dashboard:" in l), "")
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
        self.running = running_file(self)
        for patch in (mock.patch.object(cli, "find_running", return_value=None), mock.patch.object(Scanner, "start"),
                      mock.patch.object(Scanner, "schedule"), mock.patch.object(Scanner, "listen"),   # no real port 67
                      mock.patch.object(cli.Tray, "start"), mock.patch.object(cli.Tray, "stop")):        # no real icon
            patch.start()
            self.addCleanup(patch.stop)

    def test_no_update_check_reaches_the_updater(self):
        with mock.patch.dict(cli.os.environ, {"CLARITYNET_UPDATES": "off"}), mock.patch.object(cli, "Updater", wraps=cli.Updater) as made:
            port, _, thread = self.run_main("--no-update-check", "--port", str(support.free_port()))
            self.quit(port, thread)
        self.assertEqual(made.call_args[1]["checks"], False)
        self.assertEqual(made.call_args[1]["locked"], False)

    def test_serves_writes_down_its_port_and_cleans_up(self):
        port, _, thread = self.run_main("--port", str(support.free_port()))
        self.assertEqual(json.loads(self.running.read_text(encoding="utf-8")), {"port": port})
        self.quit(port, thread)
        self.assertFalse(self.running.exists())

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
