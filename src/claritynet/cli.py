# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The command line: python run.py [options], or python -m claritynet when installed."""

import argparse
import functools
import ipaddress
import json
import os
import secrets
import signal
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from . import version_text
from .actions import DEFAULT_PORT, set_startup
from .scanner import Scanner
from .server import DashboardServer, page_for, port_answers, print_devices, scan_line
from .store import STORE_FILE, Store, internet_target
from .system import MAX_ADDRESSES, SYSTEM, ScanError
from .tray import Tray
from .update import UpdateError, Updater, self_test
from .vendors import cache_dir, load_vendors

RUNNING_FILE = cache_dir() / "running.json"       # the port of the copy that runs now (it may not be --port), and its key
SERVER_EVERY = 300                                # server mode scans this often when no interval was chosen (seconds)
ON, OFF = ("on", "1", "yes", "true"), ("off", "0", "no", "false")   # words for CLARITYNET_UPDATES and CLARITYNET_UPDATE_CHECK


def subnet_type(text):
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a network range. Try something like 192.168.1.0/24.") from None
    if net.version != 4 or net.num_addresses > MAX_ADDRESSES:
        raise argparse.ArgumentTypeError(f"pick an IPv4 range of at most {MAX_ADDRESSES} addresses (/22 or smaller).")
    return net


def port_type(text):
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("pick a port from 1 to 65535.")
    return port


def internet_type(text):
    try:
        return internet_target(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a public IPv4 address. "
                                         "Use cloudflare, google, an address like 1.1.1.1, or off.") from None


def setting_changes(args):
    """The remembered settings given on the command line, as the dashboard API takes them."""
    changes = {}
    if args.every is not None:
        changes["every"] = args.every * 60
    if args.internet is not None:
        changes["internet"] = args.internet
    if args.updates is not None:
        changes["updates"] = args.updates == "on"
    return changes


def call(port, path, data=None, timeout=1.5):
    """Ask the ClarityNet on this port through its dashboard API. The JSON answer, or None.
    The copy that wrote running.json also gets its key, which shows the request comes from this computer's user."""
    body = None if data is None else json.dumps(data).encode("utf-8")
    headers = {"X-ClarityNet": "1", "Content-Type": "application/json"}
    written = running_entry()
    if written.get("key") and written.get("port") == port:
        headers["X-ClarityNet-Key"] = str(written["key"])
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except (OSError, ValueError):
        return None


def running_entry():
    """What running.json says: {"port", "key"}, or {} when there is nothing readable."""
    try:
        entry = json.loads(RUNNING_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return entry if isinstance(entry, dict) else {}


def recorded_port():
    try:
        return int(running_entry()["port"])
    except (ValueError, KeyError, TypeError):
        return None


def find_running(port):
    """The port of a ClarityNet that already runs (started at sign-in, or in another window), or None.
    It is looked for on `port` and where the last start wrote it down: when another program has the
    usual port, ClarityNet moves to a free one. A --demo copy doesn't count."""
    for candidate in dict.fromkeys((port, recorded_port())):
        state = call(candidate, "/api/state") if candidate else None
        if isinstance(state, dict) and "devices" in state and not state.get("demo"):
            return candidate
    return None


def open_running(port, args):
    """Hand over to the copy that runs: pass on --every and --internet, and open its page (not in server mode)."""
    url = f"http://127.0.0.1:{port}/"
    print(f"\n  ClarityNet is already running: {url}")
    changes = setting_changes(args)
    if changes:
        done = call(port, "/api/settings", changes) is not None
        print("  Settings changed there." if done else "  The settings could not be changed there.")
    if args.subnet:
        print("  To scan another range, quit it (Settings, Quit), then start again with --subnet.")
    print()
    if not args.no_browser and not args.server:
        webbrowser.open(url)


def quit_running(port):
    """--quit: ask the copy that runs to save and stop (the installer does this before it replaces files), and wait
    until it has: its port closes only after devices.json is written. Exit code 0 when none runs any more."""
    running = find_running(port)
    if not running:
        print("\n  ClarityNet is not running.\n")
        return 0
    call(running, "/api/quit", {})
    deadline = time.monotonic() + 10
    while port_answers(running) and time.monotonic() < deadline:      # another process: nothing to join
        time.sleep(0.2)
    stopped = not port_answers(running)
    print("\n  ClarityNet stopped.\n" if stopped else "\n  ClarityNet didn't stop in time.\n")
    return 0 if stopped else 1


def update_running(port):
    """--update while ClarityNet runs: that copy checks and installs, and this one follows it. Exit code."""
    state = (call(port, "/api/update", {"action": "check"}, timeout=40) or {}).get("update") or {}
    latest, problem = state.get("latest"), state.get("problem")
    if problem and problem.get("kind") in ("check", "unsafe"):
        print(f"\n  Couldn't check for updates: {problem['text']}\n")
        return 1
    if not latest:
        print(f"\n  You're using the latest version ({version_text()}).\n")
        return 0
    if not state.get("can"):
        print(f"\n  ClarityNet {latest['version']} is available. " + (f"Update with: {state['command']}\n" if state.get("command")
              else f"Download it from {latest['url'] or 'https://github.com/lucidarasoft/clarity-net/releases'}\n"))
        return 0
    print(f"\n  ClarityNet {latest['version']} is available, {max(1, latest['size'] // 1048576)} MB. Installing ...")
    call(port, "/api/update", {"action": "install"}, timeout=10)
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:            # another process: follow it through its API
        time.sleep(1)
        shot = call(port, "/api/state", timeout=3)
        if shot and shot.get("version") == latest["version"]:
            print(f"  Now {latest['version']}.\n")
            return 0
        problem = ((shot or {}).get("update") or {}).get("problem")
        if problem and problem.get("kind") != "check":
            print(f"  {problem['text']}\n")
            return 1
    print("  ClarityNet didn't come back in time. Start it again.\n")
    return 1


def update_here():
    """--update with no ClarityNet running: check, download and install in this process. Exit code."""
    updater = Updater(Store(STORE_FILE).load())
    if updater.way["how"] == "source":
        print("\n  Built from source. Update with git pull.\n")
        return 0
    updater.check(manual=True)
    latest = updater.latest()
    if updater.problem and updater.problem["kind"] in ("check", "unsafe"):
        print(f"\n  Couldn't check for updates: {updater.problem['text']}\n")
        return 1
    if not latest:
        print(f"\n  You're using the latest version ({version_text()}).\n")
        return 0
    if not updater.can():
        print(f"\n  ClarityNet {latest['version']} is available. " + (f"Update with: {updater.way['command']}\n" if updater.way["command"]
              else f"Download it from {latest['url'] or 'https://github.com/lucidarasoft/clarity-net/releases'}\n"))
        return 0
    print(f"\n  ClarityNet {latest['version']} is available, {max(1, latest['size'] // 1048576)} MB. Downloading ...")
    try:
        updater.install(updater.download())
    except UpdateError as problem:
        print(f"  {problem.text}\n")
        return 1
    done = updater.finish(sys.argv[1:], restart=False)
    print(f"  Now {latest['version']}.\n" if done else f"  The update didn't finish. See {updater.log}\n")
    return 0 if done else 1


def remember_port(port, key):
    """Write down where this copy runs, so the next start finds it whatever the port, and the key that lets the
    command line stop a server (`--quit`). Only this user may read the file (0600 on Linux and macOS)."""
    try:
        RUNNING_FILE.parent.mkdir(parents=True, exist_ok=True)
        RUNNING_FILE.unlink(missing_ok=True)      # made again, so the mode below applies
        with os.fdopen(os.open(RUNNING_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
            json.dump({"port": port, "key": key}, file)
    except OSError:
        pass


def server_problem(args):
    """Why these options don't go with --server, or ''."""
    if args.every == 0:
        return "Pick 1, 5 or 15 in server mode."
    clash = next((name for name, given in (("--save", args.save), ("--startup", args.startup), ("--update", args.update)) if given), "")
    return f"{clash} doesn't work with --server." if clash else ""


def main():
    parser = argparse.ArgumentParser(description="See every device on your local network, Wi-Fi or cable, in a live dashboard.")
    parser.add_argument("--subnet", type=subnet_type, metavar="RANGE",
                        help="scan this range instead of the detected one, e.g. 192.168.1.0/24 "
                             "(useful when a VPN is on)")
    parser.add_argument("--save", metavar="FILE", help="scan once, write a standalone HTML report, and exit")
    parser.add_argument("--port", type=port_type, default=DEFAULT_PORT,
                        help=f"port for the local dashboard (default {DEFAULT_PORT}); "
                             "with --startup on, sign-in starts use it too")
    parser.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    parser.add_argument("--demo", action="store_true", help="show made-up devices instead of scanning")
    parser.add_argument("--server", action="store_true",
                        help="run all day with no browser or tray; open the dashboard from other devices")
    parser.add_argument("--every", type=int, choices=(0, 1, 5, 15), metavar="MIN",
                        help="scan in the background every 1, 5 or 15 minutes (0 turns it off); remembered")
    parser.add_argument("--internet", type=internet_type, metavar="TARGET",
                        help="with each scan, ping the internet to show how fast it answers: cloudflare (1.1.1.1), "
                             "google (8.8.8.8), another public address, or off (the default); remembered")
    parser.add_argument("--startup", choices=("on", "off"),
                        help="start ClarityNet quietly when you sign in (on), or stop doing that (off)")
    parser.add_argument("--updates", choices=("on", "off"),
                        help="install new versions by themselves while the dashboard page is closed (on, the default), "
                             "or only tell you (off); remembered. CLARITYNET_UPDATES sets it for one run")
    parser.add_argument("--no-update-check", action="store_true",
                        help="never ask GitHub for a newer version (same as CLARITYNET_UPDATE_CHECK=off)")
    parser.add_argument("--update", action="store_true", help="check for a newer version now and install it")
    parser.add_argument("--quit", action="store_true", help="stop the ClarityNet that runs, after it saves its data")
    parser.add_argument("--self-test", action="store_true", help=argparse.SUPPRESS)   # the start-up test before an update
    parser.add_argument("--version", action="version", version=f"ClarityNet {version_text()}")
    args = parser.parse_args()
    if args.self_test:
        sys.exit(self_test())
    problem = server_problem(args) if args.server else ""
    if problem:
        parser.error(problem)                     # exit code 2, like any wrong option
    if args.startup:
        try:
            print(f"\n  {set_startup(args.startup == 'on', args.port)}\n")
        except (ScanError, OSError) as problem:
            print(f"\n  {problem}\n")
            sys.exit(1)
        return

    if args.quit:
        sys.exit(quit_running(args.port))
    running = None if args.save or args.demo else find_running(args.port)
    if args.update:
        sys.exit(update_running(running) if running else update_here())
    if running:                                   # one copy at a time: two would overwrite each other's devices.json
        open_running(running, args)
        return

    for stream in (sys.stdout, sys.stderr):       # device names can hold characters a console can't print
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    load_vendors()
    store = Store(None if args.demo else STORE_FILE).load()
    changes = setting_changes(args)
    if args.server and not store.settings["every"] and "every" not in changes:
        changes["every"] = SERVER_EVERY           # a server always scans; remembered like any other choice
    if changes:
        store.configure(changes)
    tray = None                                   # the Windows tray icon, made once the dashboard runs

    def show_counts():
        if tray:
            shot = scanner.snapshot()
            here, latest = [d for d in shot["devices"] if not d["away"]], (shot.get("update") or {}).get("latest")
            tray.show(len(here), sum(d["responding"] for d in here), sum(d["new"] for d in here),
                      latest["version"] if latest and shot["update"]["can"] else "")

    def scan_done(sweep):
        if args.server:
            print(scan_line(sweep), flush=True)
        else:
            print_devices(sweep)
        show_counts()
    env = os.environ.get("CLARITYNET_UPDATES", "").strip().lower()
    checks = not args.no_update_check and os.environ.get("CLARITYNET_UPDATE_CHECK", "").strip().lower() not in OFF
    updater = None if args.save else Updater(store, checks=checks, locked=True if env in ON else False if env in OFF else None,
                                             demo=args.demo)
    scanner = Scanner(args.subnet, args.demo, on_done=scan_done, store=store, updater=updater, server=args.server)

    if args.save:
        print("\n  Scanning, this takes about ten seconds ...")
        scanner.run()
        store.flush()
        if scanner.error:
            sys.exit(1)
        target = Path(args.save).expanduser().resolve()
        target.write_text(page_for(scanner.snapshot()), encoding="utf-8")
        print(f"  Saved {target}\n")
        if not args.no_browser:
            webbrowser.open(target.as_uri())
        return

    key = secrets.token_urlsafe(32)               # lets `--quit` on this computer stop a server (running.json)
    try:
        server = DashboardServer(args.port, scanner, key=key)
    except OSError:                               # another program has the port: take any free one
        server = DashboardServer(0, scanner, asked_port=args.port, key=key)
    port = server.server_address[1]
    url = scanner.address = f"http://127.0.0.1:{port}/"
    if port != args.port:
        print(f"\n  Port {args.port} is used by another program, so the dashboard uses port {port} this time.")
    if not args.demo:
        remember_port(port, key)
    print(f"\n  Dashboard: {url}")
    if args.server:
        print(f"  Server mode: a scan every {store.settings['every'] // 60} min, one line each. "
              "Stop it with Ctrl+C or claritynet --quit.", flush=True)
    else:
        print("  Scanning now. Leave this running; press Ctrl+C here (or Quit in Settings) to stop.")
    if SYSTEM == "Darwin":
        print("  If macOS asks whether your terminal may find devices on your local network, choose Allow.")
    scanner.start()
    scanner.listen()
    threading.Thread(target=scanner.schedule, daemon=True).start()

    def stop_server():
        threading.Thread(target=server.shutdown, daemon=True).start()

    def stop_for_update():                        # then main() goes on below serve_forever: save, close, switch
        scanner.paused = True
        scanner.idle.wait(30)
        stop_server()

    def update_from_tray():
        try:
            updater.act({"action": "install"})
        except ScanError:                         # this copy can't update itself (the menu item is gone soon)
            pass
    updater.busy, updater.on_install = scanner.busy, stop_for_update
    updater.start()
    if args.server:                               # Docker and systemd stop with SIGTERM; Windows consoles send Ctrl+Break
        for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), lambda *_: stop_server())
    else:
        tray = Tray({"open": functools.partial(webbrowser.open, url), "scan": scanner.start, "quit": stop_server,
                     "update": update_from_tray}, scanner.started)
        tray.start()                              # Windows: the icon in the taskbar's notification area
    server.after_change = show_counts
    show_counts()
    if not args.no_browser and not args.server:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.\n")
    finally:
        if tray:
            tray.stop()
        store.flush()                             # scan results not written yet (before the port closes: --quit waits for that)
        server.server_close()
        if not args.demo and recorded_port() == port:
            RUNNING_FILE.unlink(missing_ok=True)
    if updater.switch_ready and not args.demo:    # Update: everything is saved, now switch to the new version
        updater.finish(sys.argv[1:])
        os._exit(0)                               # at once: slow background work (port checks) must not hold up the new version
    if args.server:
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  Stopped, data saved.", flush=True)
        if scanner.busy() or scanner.checking:    # their worker threads would hold up the exit (Docker waits 10 s); all is saved
            os._exit(0)
