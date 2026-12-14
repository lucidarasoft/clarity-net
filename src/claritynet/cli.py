# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The command line: python run.py [options], or python -m claritynet when installed."""

import argparse
import errno
import functools
import getpass
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

from . import version_text
from .actions import (ADMIN, APPROVAL_WAIT, CANCELLED, DEFAULT_PORT, SERVICE_CACHE, SERVICE_DATA, SERVICE_EXIT, ServerSwitch,
                      ServiceFailed, boot_server, desktop_notify, elevate, server_turned_off, service_installed, service_status,
                      set_service, set_startup, set_tray, sign_in_start_off, start_tray, started_by, startup_file,
                      switch_command, task_on, windows_user)
from .alerts import Alerts, Invalid
from .auth import Auth, AuthError, Refused, SecurityLog, private_write, read_auth, write_password
from .log import log, set_mode
from .mqtt import Mqtt
from .scanner import Scanner
from .server import DashboardServer, TlsError, page_for, port_answers, print_devices, scan_line
from .store import BACKUP_MOST, NOT_BACKUP, Store, internet_target, store_file
from .system import MAX_ADDRESSES, SYSTEM, ScanError, as_admin, as_root
from .tray import Companion, Tray, only_one
from .update import UpdateError, Updater, how, self_test, service_update
from .vendors import cache_dir, load_vendors, set_data_dir

SERVER_EVERY = 300                                # server mode scans this often when no interval was chosen (seconds)
SERVER_LISTEN = "0.0.0.0"                         # server mode listens on every IPv4 address unless --listen says
ENV = "CLARITYNET_"                               # every option can also be set with CLARITYNET_<NAME> (see make_parser)
ON, OFF = ("on", "1", "yes", "true"), ("off", "0", "no", "false")   # words for on/off variables
ADDON_OPTIONS = {"scan_every": "EVERY", "subnet": "SUBNET", "internet": "INTERNET"}   # Home Assistant add-on option -> variable
HOST_NAME = re.compile(r"(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")


def running_file():
    """The port of the copy that runs now (it may not be --port), and its key. In the data folder, so copies with
    their own --data run side by side."""
    return cache_dir() / "running.json"


def subnet_type(text):
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a network range. Try something like 192.168.1.0/24.") from None
    if net.version != 4 or net.num_addresses > MAX_ADDRESSES:
        raise argparse.ArgumentTypeError(f"pick an IPv4 range of at most {MAX_ADDRESSES} addresses (/22 or smaller).")
    return net


def port_type(text):
    try:
        port = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't a port. Pick a port from 1 to 65535.") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("pick a port from 1 to 65535.")
    return port


def listen_type(text):
    try:
        return str(ipaddress.ip_address(text.strip().strip("[]")))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} isn't an address to listen on. "
                                         "Try 0.0.0.0 (every address), :: (IPv6 too) or 127.0.0.1 (this computer only).") from None


def parts(text):
    """The items of a comma-separated option, without spaces; ArgumentTypeError when there are none."""
    items = [part.strip() for part in text.split(",") if part.strip()]
    if not items:
        raise argparse.ArgumentTypeError("give at least one.")
    return items


def ranges_type(text):
    nets = []
    for part in parts(text):
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise argparse.ArgumentTypeError(f"{part!r} isn't a network range. Try something like 192.168.1.0/24.") from None
    return nets


def names_type(text):
    names = []
    for part in parts(text.lower()):
        name = part.strip("[]").rstrip(".")
        try:
            names.append(str(ipaddress.ip_address(name)))
        except ValueError:
            if not HOST_NAME.fullmatch(name):
                raise argparse.ArgumentTypeError(f"{part!r} isn't a name. Give the name only, like nas.home (no http:// and no port).") from None
            names.append(name)
    return names


def on_off(text):
    word = text.strip().lower()
    return "on" if word in ON else "off" if word in OFF else word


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
    mine = written.get("port") == port
    if written.get("key") and mine:
        headers["X-ClarityNet-Key"] = str(written["key"])
    tls = mine and written.get("tls") is True     # a server with --tls-cert speaks HTTPS only
    context = None
    if tls:                                       # this computer's own copy: its certificate is for another name
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    request = urllib.request.Request(f"{'https' if tls else 'http'}://127.0.0.1:{port}{path}", data=body, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return json.loads(response.read())
    except (OSError, ValueError):
        return None


def running_entry():
    """What running.json says: {"port", "key"}, or {} when there is nothing readable."""
    try:
        entry = json.loads(running_file().read_text(encoding="utf-8"))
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
        print("  To scan another range, quit ClarityNet (Settings > Quit ClarityNet), then start it again with --subnet.")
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
    if state.get("how") == "home-assistant":
        print("\n  Home Assistant keeps this add-on up to date.\n")
        return 0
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
    print("  ClarityNet did not start again in time. Start it yourself.\n")
    return 1


def update_here():
    """--update with no ClarityNet running: check, download and install in this process. Exit code."""
    updater = Updater(Store(store_file()).load())
    if updater.way["how"] == "source":
        print("\n  Built from source. Update it with git pull.\n")
        return 0
    if updater.way["how"] == "home-assistant":
        print("\n  Home Assistant keeps this add-on up to date.\n")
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


def remember_port(port, key, tls=False):
    """Write down where this copy runs, so the next start finds it whatever the port, the key that lets the
    command line talk to a server with sign-in on (`--quit`, a second start), and whether it speaks HTTPS.
    Only this user may read the file."""
    try:
        private_write(running_file(), json.dumps({"port": port, "key": key, "tls": tls}))
    except OSError:
        pass


def set_password(reset_two_step=False):
    """--set-password: ask twice (hidden) and save, whether a server runs or not; a running one uses it at the next
    sign-in. With --reset-two-step two-step verification goes off too (a lost phone and no recovery codes). Exit code."""
    if not sys.stdin.isatty():
        print("\n  This needs a terminal where you can type. In Docker, run: docker exec -it claritynet claritynet --set-password\n")
        return 1
    try:
        first = getpass.getpass("\n  New password (at least 15 characters): ")
        again = getpass.getpass("  Password again: ")
    except (EOFError, KeyboardInterrupt):
        print("\n  Nothing changed.\n")
        return 1
    if first != again:
        print("\n  The two passwords are not the same. Nothing changed.\n")
        return 1
    path = cache_dir() / "auth.json"
    try:
        family = read_auth(path).get("viewer") or ""
    except (OSError, ValueError):                 # a broken file is written again from the new password
        family = ""
    try:                                          # every session from before ends
        write_password(path, first, since=time.time(), family=family, **({"two_step": None} if reset_two_step else {}))
    except Refused as problem:
        print(f"\n  {problem} Nothing changed.\n")
        return 1
    except OSError as problem:
        print(f"\n  Couldn't save it in {cache_dir()} ({problem.strerror}).\n")
        return 1
    security = SecurityLog(cache_dir() / "security.json")
    security.add("password_reset", "command line")
    if reset_two_step:
        security.add("two_step_off", "command line")
    print("\n  Password saved." + (" Two-step verification is off." if reset_two_step else "")
          + " Every device is signed out: sign in again with the new password.\n")
    return 0


def service(what, port, user=None):
    """--service on|off|status: print what was done, or why nothing was. Exit code: 0 done (status: it runs), else a
    SERVICE_EXIT code. Windows without administrator rights: the same again with them (service_elevated). Windows
    and macOS: the copy that runs here stops once the new server is ready to start (one copy at a time; it saves its
    data first), and after "on" this waits until the server answers. `user`: --service-user (see set_task)."""
    code = 0
    try:
        if what == "status":
            lines, running = service_status()
            code = 0 if running else 1
        elif SYSTEM == "Windows" and not as_admin():
            return service_elevated(what, port)
        else:
            lines = set_service(what == "on", port, user, functools.partial(stop_running, port, what == "on"))
            if what == "on" and SYSTEM in ADMIN and not answers_soon(port):
                lines.append("It hasn't answered yet. Look again with: claritynet --service status")
                code = 4
    except ServiceFailed as problem:
        print(f"\n  {problem}\n")
        return problem.code
    except (ScanError, OSError) as problem:
        print(f"\n  {problem}\n")
        return 1
    print("\n" + "".join(f"  {line}\n" for line in lines))
    return code


def stop_running(port, any_copy):
    """--service: stop the ClarityNet that runs on this computer; it saves its data first. Turning off (not `any_copy`):
    only a server, never the desktop app that asked for it."""
    running = find_running(port)
    if running and (any_copy or (call(running, "/api/state") or {}).get("server")):
        quit_running(running)


def service_elevated(what, port):
    """Windows without administrator rights: --service again with them, after the Windows approval prompt, for this
    person (their account and data folder: the approval may come from another account). Waits, then says how it went
    from the exit code. Turned on: the sign-in start goes here (the step with rights never touches this person's
    files)."""
    if what == "off" and not boot_server():
        print("\n  Server mode is not on.\n")
        return 0
    print("\n  Windows may ask for approval. If it does, look for the prompt. It may be waiting in the taskbar.")
    code = elevate(switch_command(what, port), time.monotonic() + APPROVAL_WAIT)
    if code == CANCELLED:
        lines = [f"Not turned {what}. Windows approval was not given."]
    elif code is None:
        lines, code = ["No approval was given."], 1
    elif code:
        lines = [SERVICE_EXIT.get(code, SERVICE_EXIT[1])]
    elif what == "on":
        lines = [*sign_in_start_off(startup_file()), *task_on(windows_user(), port)]
        set_tray(True)                            # its icon, now and at each sign-in (the server removes it when off)
        start_tray()
    else:
        set_tray(False)
        lines = ["Server mode is off.", f"Your data is kept in {cache_dir()}."]
    print("\n" + "".join(f"  {line}\n" for line in lines))
    return code


def tray_only():
    """--tray (Windows, from the sign-in entry the server at boot writes): only the notification area icon for that
    server (tray.Companion), once for each person. Exit code."""
    if SYSTEM != "Windows":
        print("\n  --tray works on Windows only.\n")
        return 2
    if not only_one():                            # it shows already
        return 0

    def ask(path, data, timeout=5):
        port = recorded_port()
        return call(port, path, data, timeout=timeout) if port else None

    def open_page():
        entry = running_entry()
        if entry.get("port"):
            webbrowser.open(f"{'https' if entry.get('tls') is True else 'http'}://127.0.0.1:{entry['port']}/")

    def entry_gone():
        return not startup_file().exists()
    Companion(ask, open_page, entry_gone, desktop_notify).run()
    return 0


def answers_soon(port, wait=20):
    """The dashboard on `port` answers within `wait` seconds (the server at boot was just started)."""
    deadline = time.monotonic() + wait
    while not port_answers(port):                 # another process: nothing to join
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.5)
    return True


def update_service(args):
    """--update --service-update (the service's helper, started by systemd), or --update on a computer with the Linux
    service: the helper installs for the service, with sudo now. Its own data folder, never the service's. Exit code."""
    if not as_root():
        print("\n  The ClarityNet service updates itself at night when Automatic updates is on. "
              "To update it now: sudo claritynet --update\n" if not args.service_update else "\n  Run this with sudo.\n")
        return 0 if not args.service_update else 1
    if not args.service_update:
        print(f"\n  For the ClarityNet service ({SERVICE_DATA}).")
    set_mode(True, args.quiet)                    # one line each with the time, like the service's own log
    use_data(SERVICE_CACHE)
    return service_update(asked=not args.service_update)


def restore(name, replace, port):
    """--restore FILE [--replace]: load a backup into this copy's data folder, never while a copy runs (it would write
    its own list over it). Settings stay as they are. Exit code."""
    running = find_running(port) or (recorded_port() if recorded_port() and port_answers(recorded_port()) else None)
    if running:
        print("\n  ClarityNet is running. Stop it first (Quit in Settings, claritynet --quit, or for the Linux service "
              "sudo systemctl stop claritynet), then try again.\n")
        return 1
    try:
        raw = Path(name).expanduser().read_bytes()
    except OSError as problem:
        print(f"\n  Can't read {name} ({(problem.strerror or 'not a file').lower()}).\n")
        return 1
    if len(raw) > BACKUP_MOST:
        print("\n  That file is too big. A backup is at most 5 MB.\n")
        return 1
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):          # UnicodeDecodeError is a ValueError
        print(f"\n  {NOT_BACKUP}\n")
        return 1
    try:
        counts = Store(store_file()).load().restore(data, "replace" if replace else "add")
    except Invalid as problem:
        print(f"\n  {problem} Nothing changed.\n")
        return 1
    except ScanError as problem:
        print(f"\n  {problem}\n")
        return 1
    devices, networks = counts["devices"], counts["networks"]
    on = f" on {networks} network{'' if networks == 1 else 's'}" if networks else ""     # a 1.0 file has no networks
    print(f"\n  Restored {devices} device{'' if devices == 1 else 's'}{on} "
          f"({'replaced everything' if replace else 'added to what was here'}). Settings stayed as they were.\n")
    return 0


def password_from_file(auth, name):
    """--password-file: set the password from a file (Docker secrets) when none is set yet; never replace one.
    A file that can't be read or a password the rules refuse stops the start (exit code 2), like a wrong option."""
    if not auth.needed():
        log("WARN", "Password file ignored: a password is already set. Use --set-password to change it.")
        return
    try:
        text = Path(name).expanduser().read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as problem:
        log("ERROR", f"Can't read the password file {name} ({getattr(problem, 'strerror', None) or 'not UTF-8 text'}).")
        sys.exit(2)
    try:
        auth.set(text[:-2] if text.endswith("\r\n") else text[:-1] if text.endswith("\n") else text)   # one newline only
    except Refused as problem:
        log("ERROR", f"The password in {name} can't be used: {problem}")
        sys.exit(2)
    log("INFO", "Owner password set from the password file.")
    auth.security.add("setup", "command line")


def server_problem(args):
    """Why these options don't go with --server, or ''."""
    if args.every == 0:
        return "Pick 1, 5 or 15 in server mode."
    clash = next((name for name, given in (("--save", args.save), ("--startup", args.startup), ("--update", args.update)) if given), "")
    return f"{clash} doesn't work with --server." if clash else ""


def start_auth(args):
    """Server mode: the owner password and sessions (in memory for the demo), the password file, and at a first
    start the setup code in the log. None in desktop mode. A broken auth.json stops the start (exit code 1)."""
    if not args.server:
        return None
    try:
        auth = Auth(None if args.demo else cache_dir())
    except AuthError as problem:
        log("ERROR", str(problem))
        sys.exit(1)
    if args.password_file:
        password_from_file(auth, args.password_file)
    return auth


def supervisor():
    """The Home Assistant add-on: the Supervisor's address, from the name Home Assistant gives it in every add-on's hosts
    file (never a fixed address), so requests from Home Assistant's panel (ingress) count as the owner's. None
    elsewhere, or when the name is unknown (then the panel can't open ClarityNet, and the log says so)."""
    if how()["how"] != "home-assistant":
        return None
    try:
        return socket.gethostbyname("supervisor")
    except OSError:
        log("WARN", "Home Assistant's panel can't open ClarityNet: the Supervisor's address is unknown. "
                    "Open ClarityNet's own address and sign in.")
        return None


def start_server(args, scanner, key, auth):
    """The dashboard's web server. Desktop mode: on this computer only, and on any free port when another program
    has the one asked for. Server mode: on --listen (every address by default, always with sign-in), and a busy
    port stops the start (exit code 1): a moving port would break bookmarks and Docker port maps."""
    if not args.server:
        try:
            return DashboardServer(args.port, scanner, key=key)
        except OSError:                           # another program has the port: take any free one
            return DashboardServer(0, scanner, asked_port=args.port, key=key)
    listen = args.listen or SERVER_LISTEN
    tls = (str(Path(args.tls_cert).expanduser()), str(Path(args.tls_key).expanduser())) if args.tls_cert else None
    try:
        return DashboardServer(args.port, scanner, key=key, auth=auth, listen=listen, allow=args.allow_from,
                               names=args.host_name or (), tls=tls, proxies=args.trusted_proxy or (), ingress=supervisor())
    except TlsError as problem:
        log("ERROR", f"HTTPS can't start: {problem}")
        sys.exit(2)
    except OSError as problem:
        if problem.errno in (errno.EADDRNOTAVAIL, getattr(errno, "WSAEADDRNOTAVAIL", None)):
            log("ERROR", f"This computer has no address {listen}. Pick another with --listen.")
        elif problem.errno == errno.EACCES and args.port < 1024 and os.name == "posix":
            log("ERROR", f"Port {args.port} needs root rights. Pick a port above 1023 with --port.")
        else:
            log("ERROR", f"Port {args.port} is in use by another program. Pick another with --port.")
        sys.exit(1)


def stop_on_signals(stop, reload=None):
    """Server mode: stop cleanly on SIGTERM (Docker, systemd), SIGINT (Ctrl+C) and SIGBREAK (Ctrl+Break in a Windows
    console); with HTTPS, load the certificate again on SIGHUP (Linux, macOS), in a thread of its own (the main
    thread may hold the lock it takes). Python lets only the main thread set these; elsewhere (cli.main run in a
    thread) nothing is set."""
    if threading.current_thread() is not threading.main_thread():
        return
    for name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop())
    if reload and hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: threading.Thread(target=reload, kwargs={"force": True}, daemon=True).start())


def show_setup(auth, server, url):
    """At a first start: where to go and the setup code, in the log (at WARN, so --quiet shows it too). Listening on
    every address (plain HTTP, no proxy on this computer), a browser on this computer can open 127.0.0.1 instead,
    with no setup code (Handler.local); the log says so, as people on the server often open the network address."""
    if not (auth and auth.needed()):
        return
    log("WARN", f"First start: open {url.rstrip('/')} and enter the setup code {auth.new_code()}")
    here = ipaddress.ip_address("127.0.0.1")
    if ipaddress.ip_address(server.listen).is_unspecified and not server.tls and not server.proxied(here):
        log("WARN", f"On this computer, open http://{here}:{server.server_address[1]} instead. No setup code is needed there.")


def make_parser():
    """The options, and next to each the CLARITYNET_ variable that can set it: (parser, [(action, NAME)])."""
    parser = argparse.ArgumentParser(description="See every device on your local network, Wi-Fi or cable, in a live dashboard. "
                                                 "Each option can also be set with the environment variable named next to it. "
                                                 "An option on the command line wins over its variable.",
                                     epilog=f"{ENV}INSTALL=docker, home-assistant or systemd says how ClarityNet runs, so "
                                            "updates work the right way (the Docker image, the Home Assistant add-on and "
                                            "--service on set it). Server mode installs updates at night (2 to 5 am).")
    variables = []

    def add(*flags, env="", **options):           # env: "PORT", or "SERVER=1" for a switch (the name, then how to turn it on)
        if env:
            options["help"] += f" [{ENV}{env}]"
        action = parser.add_argument(*flags, **options)
        if env:
            variables.append((action, env.split("=")[0]))
    add("--subnet", type=subnet_type, metavar="RANGE", env="SUBNET",
        help="scan this range instead of the detected one, e.g. 192.168.1.0/24 (useful when a VPN is on)")
    add("--save", metavar="FILE", help="scan once, write a standalone HTML report, and exit")
    add("--port", type=port_type, env="PORT",
        help=f"port for the local dashboard (default {DEFAULT_PORT}). With --startup on, the start at sign-in uses it too")
    add("--no-browser", action="store_true", help="don't open the browser automatically")
    add("--demo", action="store_true", help="show sample devices instead of scanning")
    add("--server", action="store_true", env="SERVER=1",
        help="run in server mode, 24/7, with no browser window or tray icon. Open the dashboard from other devices")
    add("--listen", type=listen_type, metavar="ADDRESS", env="LISTEN",
        help=f"server mode: the address to listen on. {SERVER_LISTEN} (the default, every IPv4 address), "
             ":: (also IPv6) or 127.0.0.1 (this computer only, for a reverse proxy)")
    add("--allow-from", type=ranges_type, metavar="RANGES", env="ALLOW_FROM",
        help="server mode: answer only these network ranges, e.g. 192.168.1.0/24. Put a comma between several. "
             "This computer is always allowed. The default is every home network range")
    add("--host-name", type=names_type, metavar="NAMES", env="HOST_NAME",
        help="server mode: also open the dashboard by this name, e.g. nas.home. Put a comma between several")
    add("--tls-cert", metavar="FILE", env="TLS_CERT",
        help="server mode: use HTTPS with this certificate (PEM, the full chain). Needs --tls-key")
    add("--tls-key", metavar="FILE", env="TLS_KEY", help="server mode: the private key of --tls-cert (PEM, no password)")
    add("--trusted-proxy", type=ranges_type, metavar="RANGES", env="TRUSTED_PROXY",
        help="server mode: the address of your reverse proxy, e.g. 127.0.0.1. Only this proxy may give the real visitor "
             "address and scheme (X-Forwarded-For, -Proto, -Host). Put a comma between several")
    add("--data", metavar="DIR", env="DATA",
        help="keep ClarityNet's data in this folder instead of the usual one (the folder is made if it is missing). "
             "Copies with their own folder and port can run at the same time")
    add("--every", type=int, choices=(0, 1, 5, 15), metavar="MIN", env="EVERY",
        help="scan in the background every 1, 5 or 15 minutes (0 turns it off). ClarityNet remembers it")
    add("--internet", type=internet_type, metavar="TARGET", env="INTERNET",
        help="with each scan, ping the internet to show how fast it answers: cloudflare (1.1.1.1), "
             "google (8.8.8.8), another public address, or off (the default). ClarityNet remembers it")
    add("--startup", choices=("on", "off"), help="start ClarityNet quietly when you sign in (on), or stop doing that (off)")
    add("--service", choices=("on", "off", "status"),
        help="on: run ClarityNet in server mode, so it starts each time the computer starts, before anyone signs in "
             "(--port works too; on Linux and macOS use sudo, and Windows may ask for approval). off: turn server mode "
             "off. status: show how it runs. Linux uses a system service, Windows a scheduled task, macOS a LaunchDaemon")
    add("--restore", metavar="FILE", help="load a backup file (Settings > Data and backup > Download backup) into this copy, then "
                                          "exit. Its names, groups and notes fill in only empty ones, and the history is joined")
    add("--replace", action="store_true", help="with --restore: replace every network and device with the backup's")
    add("--updates", type=on_off, choices=("on", "off"), env="UPDATES",
        help="install new versions automatically while the dashboard page is closed (on, the default), "
             "or only tell you about them (off). ClarityNet remembers it. The variable sets it for one run only, and then the page cannot change it")
    add("--no-update-check", action="store_true", env="UPDATE_CHECK=off", help="never ask GitHub for a newer version")
    add("--quiet", action="store_true", env="QUIET=1", help="server mode: log only warnings and errors")
    add("--update", action="store_true", help="check for a newer version now and install it")
    add("--service-update", action="store_true", help=argparse.SUPPRESS)   # the Linux service's update helper (root)
    add("--service-user", metavar="USER", help=argparse.SUPPRESS)   # Windows: the account --service on runs the server as
    add("--quit", action="store_true", help="stop the running ClarityNet, after it saves its data")
    add("--tray", action="store_true", help="Windows: show only the notification area icon for the ClarityNet server "
                                            "on this computer (ClarityNet starts this at sign-in)")
    add("--set-password", action="store_true", help="server mode: set the owner password (asks twice), then exit")
    add("--reset-two-step", action="store_true", help="with --set-password: also turn two-step verification off (for a lost phone)")
    add("--password-file", metavar="FILE", env="PASSWORD_FILE",
        help="server mode: set the owner password from this file when none is set yet (for Docker secrets)")
    add("--self-test", action="store_true", help=argparse.SUPPRESS)   # the start-up test before an update
    add("--version", action="version", version=f"ClarityNet {version_text()}")
    return parser, variables


def env_value(action, text):
    """A variable's text as its option's value, checked the way the flag is. Raises ValueError with the reason."""
    if action.nargs == 0:                         # a switch
        if text.lower() not in ON + OFF:
            raise ValueError("use 1 to turn it on or 0 to turn it off.")
        return text.lower() in ON
    try:
        value = action.type(text) if action.type else text
    except argparse.ArgumentTypeError as problem:
        raise ValueError(str(problem)) from None
    except ValueError:                            # int()
        raise ValueError(f"{text!r} isn't a number.") from None
    if action.choices is not None and value not in action.choices:
        words = [str(choice) for choice in action.choices]
        raise ValueError(f"pick {', '.join(words[:-1])} or {words[-1]}.")
    return value


def from_env(parser, args, variables):
    """Fill each option not given on the command line from its CLARITYNET_ variable; an empty one counts as unset.
    A wrong value stops here like a wrong flag (exit code 2), naming the variable. Returns the short names used."""
    used = []
    for action, name in variables:
        text, given = os.environ.get(ENV + name, "").strip(), getattr(args, action.dest)
        if not text or (given is not None and given is not False):     # `is`: --every 0 was given too
            continue
        try:
            value = env_value(action, text)
        except ValueError as problem:
            parser.error(f"{ENV}{name}: {problem}")
        setattr(args, action.dest, not value if name == "UPDATE_CHECK" else value)   # UPDATE_CHECK=off is --no-update-check
        used.append(name)
    return used


def from_addon(parser, args, variables):
    """The Home Assistant add-on: its Configuration tab (options.json, which Home Assistant writes in the data folder)
    fills each option the command line and the variables left unset, checked like that variable (ADDON_OPTIONS). A
    wrong value stops here like a wrong flag (exit code 2). Returns the variable names used."""
    try:
        options = json.loads((Path(args.data) / "options.json").read_text(encoding="utf-8")) if args.data else None
    except (OSError, ValueError):
        options = None
    if not isinstance(options, dict):
        return []
    actions, used = {name: action for action, name in variables}, []
    for key, name in ADDON_OPTIONS.items():
        action, value = actions[name], options.get(key)
        if value is None or value == "" or getattr(args, action.dest) is not None:
            continue
        try:
            setattr(args, action.dest, env_value(action, str(value)))
        except ValueError as problem:
            parser.error(f"Add-on option {key}: {problem}")
        used.append(name)
    return used


def use_data(text):
    """--data: keep every file in this folder, made when missing (only this user may open it on Linux and macOS).
    A folder that can't be written stops here with one line and exit code 2."""
    folder = Path(text).expanduser().resolve()   # a relative path: from the folder ClarityNet starts in
    try:
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=folder):
            pass
    except OSError as problem:
        print(f"Can't write to {folder}: {(problem.strerror or 'not a folder').lower()}.", file=sys.stderr)
        sys.exit(2)
    set_data_dir(folder)


def main():
    parser, variables = make_parser()
    args = parser.parse_args()
    used = from_env(parser, args, variables)
    if how()["how"] == "home-assistant":
        used += from_addon(parser, args, variables)
    set_mode(args.server, args.quiet)
    args.port = args.port or DEFAULT_PORT
    locked = None
    if "UPDATES" in used:                         # the variable decides for this run only (not remembered; the page's switch is locked)
        locked, args.updates = args.updates == "on", None
    if args.service_user and args.service not in ("on", "off"):
        parser.error("--service-user goes with --service on or off.")
    if args.service:
        if args.data:                             # read only: --service writes no file in this folder
            set_data_dir(Path(args.data).expanduser().resolve())
        sys.exit(service(args.service, args.port, args.service_user))
    if args.service_update or args.update and service_installed() and not args.data:
        sys.exit(update_service(args))
    if args.replace and not args.restore:
        parser.error("--replace goes with --restore FILE.")
    if args.reset_two_step and not args.set_password:
        parser.error("--reset-two-step goes with --set-password.")
    if (args.set_password or args.restore) and not args.data and service_installed() and as_root():
        args.data = SERVICE_DATA                  # sudo on a computer with the Linux service: its data
        print(f"\n  For the ClarityNet service ({SERVICE_DATA}).")
    if args.data:
        use_data(args.data)
    if args.self_test:
        sys.exit(self_test())
    if args.set_password:
        sys.exit(set_password(args.reset_two_step))
    if args.restore:
        sys.exit(restore(args.restore, args.replace, args.port))
    problem = server_problem(args) if args.server else ""
    if problem:
        parser.error(problem)                     # exit code 2, like any wrong option
    server_only = next((flag for flag, given in (("--password-file", args.password_file), ("--listen", args.listen),
                                                 ("--allow-from", args.allow_from), ("--host-name", args.host_name),
                                                 ("--tls-cert", args.tls_cert), ("--tls-key", args.tls_key),
                                                 ("--trusted-proxy", args.trusted_proxy)) if given), "")
    if server_only and not args.server and not (args.quit or args.update):     # variables in a container may be set for both
        parser.error(f"{server_only} works only with --server.")
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error("--tls-cert and --tls-key go together: give both.")
    if args.startup:
        try:
            print(f"\n  {set_startup(args.startup == 'on', args.port)}\n")
        except (ScanError, OSError) as problem:
            print(f"\n  {problem}\n")
            sys.exit(1)
        return

    if args.quit:
        sys.exit(quit_running(args.port))
    if args.tray:
        sys.exit(tray_only())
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
    store = Store(None if args.demo else store_file()).load()
    changes = setting_changes(args)
    if args.server and not store.settings["every"] and "every" not in changes:
        changes["every"] = SERVER_EVERY           # a server always scans; remembered like any other choice
    if changes:
        store.configure(changes)
    tray = None                                   # the Windows tray icon, made once the dashboard runs

    def show_counts():                            # the icon here, or the one at sign-in of the server at boot (/api/tray)
        if tray or switch and switch.by == "task":
            shot = scanner.snapshot()
            here, latest = [d for d in shot["devices"] if not d["away"]], (shot.get("update") or {}).get("latest")
            counts = (len(here), sum(d["responding"] for d in here), sum(d["new"] for d in here))
            if counts != scanner.counts:
                scanner.counts = counts
                scanner.tray_changed()            # the icon of a server at boot (/api/tray waits for this)
            if tray:
                tray.show(*scanner.counts, latest["version"] if latest and shot["update"]["can"] else "")

    def scan_done(sweep):
        if args.server:
            sweep.addresses = server.urls()       # after each scan: an address from DHCP may have changed
            log("ERROR" if sweep.error else "INFO", scan_line(sweep))
        else:
            print_devices(sweep)
        show_counts()
    updater = None if args.save else Updater(store, checks=not args.no_update_check, locked=locked, demo=args.demo,
                                                 server=args.server)
    alerts = None if args.save else Alerts(store, None if args.demo else cache_dir() / "secrets.json", server=args.server,   # a report sends none
                                           state_path=None if args.demo else cache_dir() / "alerts.json")
    mqtt = Mqtt(store, alerts.secrets) if args.server else None     # Home Assistant presence (Settings > Integrations)
    switch = None if args.save else ServerSwitch(args.port, args.demo, args.server, started_by() if args.server and not args.demo else "terminal")
    if switch and switch.by == "task":            # the server at boot on Windows
        if server_turned_off():
            log("INFO", "Server mode was turned off in Settings, so ClarityNet doesn't start. Your data is kept. "
                        "To use it again, open ClarityNet from the Start menu.")
            return
        try:
            set_tray(store.settings["tray"])      # the icon at sign-in, as Settings > General says
        except OSError as problem:
            log("WARN", f"The icon at sign-in could not be set: {problem}")
    scanner = Scanner(args.subnet, args.demo, on_done=scan_done, store=store, updater=updater, server=args.server, env=used,
                      alerts=alerts, mqtt=mqtt, switch=switch)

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

    auth = start_auth(args)
    key = secrets.token_urlsafe(32)               # lets the command line on this computer talk to a server (running.json)
    server = start_server(args, scanner, key, auth)
    port = server.server_address[1]
    url = scanner.address = f"http://127.0.0.1:{port}/"
    mac_note = "If macOS asks whether your terminal may find devices on your local network, choose Allow."
    if not args.demo:
        remember_port(port, key, server.context is not None)
    if args.server:
        scanner.addresses = server.urls()
        log("INFO", f"ClarityNet {version_text()} started in server mode" + (" with sample devices" if args.demo else ""))
        log("INFO", "Data: sample devices, in memory only. Nothing is saved." if args.demo else f"Data folder: {cache_dir()}")
        if used:
            log("INFO", f"Settings from the environment: {', '.join(used)}")
        for address in scanner.addresses:
            log("INFO", f"Dashboard: {address}")
        log("INFO", f"ClarityNet scans every {store.settings['every'] // 60} min and writes one line for each scan.")
        log("INFO", "To stop it, press Ctrl+C in this window, or run claritynet --quit in another terminal." if switch.by == "terminal"
            else "To stop it, open Settings > General on the dashboard.")
        show_setup(auth, server, scanner.addresses[0])
        if SYSTEM == "Darwin":
            log("INFO", mac_note)
    else:
        if port != args.port:
            print(f"\n  Port {args.port} is used by another program, so the dashboard uses port {port} this time.")
        print(f"\n  Dashboard: {url}")
        print("  Scanning now. Leave this window open. To stop ClarityNet, press Ctrl+C here, or use Settings > Quit ClarityNet.")
        if SYSTEM == "Darwin":
            print(f"  {mac_note}")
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
    updater.busy, updater.on_install, updater.on_new = scanner.busy, stop_for_update, scanner.new_version
    updater.start()
    if args.server:
        stop_on_signals(stop_server, server.reload_tls if server.tls else None)
        mqtt.start()
    else:
        tray = Tray({"open": functools.partial(webbrowser.open, url), "scan": scanner.start, "quit": stop_server,
                     "update": update_from_tray}, scanner.started)
        tray.start()                              # Windows: the icon in the taskbar's notification area
    scanner.start()                               # after the signal handlers: a stop during the first scan still saves
    scanner.listen()
    threading.Thread(target=scanner.schedule, daemon=True).start()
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
        if mqtt:
            mqtt.stop()                           # "offline": Home Assistant shows its entities as unavailable
        store.flush()                             # scan results not written yet (before the port closes: --quit waits for that)
        if auth:
            auth.sessions.flush()                 # last-used times of sign-ins and tokens
            auth.tokens.flush()
        server.server_close()
        if not args.demo and recorded_port() == port:
            running_file().unlink(missing_ok=True)
    if updater.switch_ready and not args.demo:    # Update: everything is saved, now switch to the new version
        updater.finish(sys.argv[1:])
        os._exit(0)                               # at once: slow background work (port checks) must not hold up the new version
    if args.server:
        log("INFO", "Stopped, data saved.")
        if scanner.busy() or scanner.checking:    # their worker threads would hold up the exit (Docker waits 10 s); all is saved
            os._exit(0)
