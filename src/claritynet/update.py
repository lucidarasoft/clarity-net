# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Updates: how this copy was installed, a daily check for a newer signed release on GitHub, the download, and
the install, with the person's data kept.

Every release carries claritynet-update.json (version, notes, level, and each file's size and SHA-256) and its
Ed25519 signature (tools/sign_update.py). Nothing is trusted before the signature checks with a key in KEYS.
Installers, the one file (.pyz) and pip installs update themselves; the Linux service asks a root helper
(service_update); Docker, pipx with uv, uv tools and system Pythons only show the command that updates them; Home
Assistant updates its add-on itself; a source checkout never checks. Server mode installs at night (policy)."""

import base64
import binascii
import hashlib
import json
import os
import random
import re
import shutil
import site
import socket
import ssl
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from importlib import util
from pathlib import Path

from . import __version__
from .actions import SERVICE_CACHE, SERVICE_DATA, UPDATE_REQUEST, desktop_notify, program, start_command
from .ed25519 import verify
from .log import say
from .system import NO_WINDOW, SYSTEM, ScanError, limited, run
from .vendors import cache_dir

try:
    from importlib import metadata
except ImportError:                               # not before Python 3.8
    metadata = None
try:
    import fcntl                                  # the service's update helper takes a lock (Linux)
except ImportError:                               # Windows
    fcntl = None

SOURCE = "https://github.com/lucidarasoft/clarity-net/releases"
KEYS = {                                          # key id (first 16 hex of the key's SHA-256) -> public key
    "307b32a43d2cbb06": "6f999872aa78e8d28156792db0817d3663a956719f8a1614f7b06c3aabe7a938",   # release key (CI)
    "9f05f002189b8e2b": "e209810c6e57874c1ba95a27af537ff66025d4cd6a94251c588e06cfa8a9bcfb",   # backup key (offline)
}
try:                                              # a local test build only (make_installer.py --test-update); never released
    from ._update_test import KEYS, SOURCE        # noqa: F811
except ImportError:
    pass

MANIFEST = "claritynet-update.json"
MAX_MANIFEST, MAX_SIG, MAX_FILE = 65536, 4096, 200 * 1024 * 1024
TIMEOUT = 15                                      # seconds for one request
HOUR, DAY = 3600, 86400
FIRST_CHECK = (300, 900)                          # the first check comes 5 to 15 minutes after start
CALM = 600                                        # nobody looked at the page for 10 minutes: a calm moment to install
COUNTDOWN = 60                                    # "Restarting to update in 60 s"
SHOW = 1.2                                        # seconds an open page gets to show "Updating" before the program stops
HIDDEN = 15                                       # no poll for this long during a countdown: the tab is hidden
WAIT = {"normal": 3 * DAY, "important": 3 * DAY, "critical": HOUR}   # the page never closed: countdown after this
LEVELS = ("normal", "important", "critical")
LATER = {"1h": HOUR, "tomorrow": DAY, "skip": 0}
LATER_FOR = {"normal": ("1h", "tomorrow", "skip"), "important": ("1h", "tomorrow"), "critical": ("1h",)}
FILE_FOR = {"installer-user": "installer", "installer-all": "installer", "pyz": "pyz", "pip": "wheel"}
NIGHT = (2, 5)                                    # server mode installs from 2 to 5 am, server time (critical: any time)
SYSTEM_WAIT = 15 * 60                             # the service's update helper answers within this, or the page says so
STARTED = 20                                      # seconds after a restart: a new version that can't start has failed by then
RESULT = Path(SERVICE_CACHE) / "result.json"      # what the service's update helper did last (it writes, the service reads)
MAX_STORE = 32 * 1024 * 1024                      # the service's devices.json is read up to this (it stays far smaller)
DOCKER = ("docker compose pull && docker compose up -d", "docker pull ghcr.io/lucidarasoft/claritynet:1")
DOCKER_RUN = "Using docker run? Pull the image, then start the container again."
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{7C5B2A3E-1D4F-4B8A-9E61-3F2C8D0A5B17}_is1"
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
FILE_NAME = re.compile(r"[\w.+-]{1,120}")
SHA256 = re.compile(r"[0-9a-f]{64}")
UNSAFE = "The download didn't pass the safety check, so it was deleted."
WHEEL_TEST = "import sys; sys.path.insert(0, sys.argv.pop(1)); sys.argv[1:] = ['--self-test']; from claritynet.cli import main; main()"

# The switch to the new version, run by its own Python because the files it changes can't change while they run.
# Windows: started after ClarityNet stopped; it waits for the old process, and for a launcher (claritynet.exe) to let
# go of its file, swaps the file or runs pip, then always starts ClarityNet again, old or new. Linux and macOS run it
# and wait for it, then become the new program. pip: a copy of the old version goes back if pip fails, so a failed
# update never leaves a broken install. Exit code 0 when the new version is in place.
HELPER = r"""
import ctypes, json, os, shutil, subprocess, sys, time
plan = json.loads(sys.argv[1])
ok, kept = True, []
try:
    if os.name == "nt":
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.restype = kernel.CreateFileW.restype = ctypes.c_void_p
        for pid in plan["wait"]:
            handle = kernel.OpenProcess(0x00100000, False, pid)
            if handle:
                kernel.WaitForSingleObject(ctypes.c_void_p(handle), 60000)
                kernel.CloseHandle(ctypes.c_void_p(handle))
        for path in plan.get("unlock", []):
            for _ in range(150):
                handle = kernel.CreateFileW(path, 0x40000000, 0, None, 3, 0x80, None)
                if handle not in (None, ctypes.c_void_p(-1).value):
                    kernel.CloseHandle(ctypes.c_void_p(handle))
                    break
                time.sleep(0.2)
    with open(plan["log"], "a", encoding="utf-8") as log:
        try:
            for source in plan.get("keep", []):
                copy = os.path.join(plan["keep_to"], os.path.basename(source))
                shutil.rmtree(copy, ignore_errors=True)
                shutil.copytree(source, copy)
                kept.append((source, copy))
            if plan.get("replace"):
                os.replace(plan["replace"][0], plan["replace"][1])
                log.write("Replaced the program file.\n")
            if plan.get("run"):
                log.flush()
                done = subprocess.run(plan["run"], stdout=log, stderr=log, stdin=subprocess.DEVNULL, timeout=300,
                                      creationflags=0x08000000 if os.name == "nt" else 0)
                log.write("Exit code %s" % done.returncode + "\n")
                ok = done.returncode == 0
        except (OSError, subprocess.SubprocessError) as problem:
            log.write("Update failed: %s" % problem + "\n")
            ok = False
        if not ok and kept:
            for source, copy in kept:
                shutil.rmtree(source, ignore_errors=True)
                shutil.copytree(copy, source)
            folder = os.path.dirname(kept[0][0])
            for name in os.listdir(folder):
                if name.startswith("~") and "laritynet" in name:
                    shutil.rmtree(os.path.join(folder, name), ignore_errors=True)
            log.write("Put the old version back.\n")
except (OSError, subprocess.SubprocessError):
    ok = False
finally:
    if plan.get("start"):
        subprocess.Popen(plan["start"], creationflags=0x08000000 | 0x00000200, close_fds=True)
sys.exit(0 if ok else 1)
"""


class UpdateError(Exception):
    """A problem with an update, said for the person: kind is "check", "unsafe", "download", "test" or "failed"."""

    def __init__(self, kind, text, details=""):
        super().__init__(text)
        self.kind, self.text, self.details = kind, text, details


class Cancelled(Exception):
    """The person stopped the download."""


def updates_dir():
    """Downloads, the cached manifest, the last update's note and log, and the copy of devices.json from before."""
    return cache_dir() / "updates"


def version_tuple(text):
    """(1, 2, 3) for "1.2.3"; None for anything else (a source checkout's "1.2.dev0" too)."""
    found = VERSION.fullmatch(text) if isinstance(text, str) else None
    return tuple(int(part) for part in found.groups()) if found else None


def newer(version, than):
    """True when release `version` is newer than `than` (a source version is never compared)."""
    a, b = version_tuple(version), version_tuple(than)
    return bool(a and b and a > b)


def note_groups(sections, notes):
    """Release notes in groups, [{"title", "notes"}], at most 40 lines in all: the "###" groups of the release pull
    request when it has them, else all the notes as one group with no title (the page never makes up a heading)."""
    groups, left = [], 40
    for group in sections if isinstance(sections, list) else []:
        lines = group.get("notes") if isinstance(group, dict) else None
        lines = [str(line)[:300] for line in lines[:left]] if isinstance(lines, list) else []
        if lines:
            groups.append({"title": str(group.get("title") or "")[:80], "notes": lines})
            left -= len(lines)
    return groups or ([{"title": "", "notes": list(notes)}] if notes else [])


def read_manifest(data, sig):
    """The manifest from its bytes and signature file, checked and tidied. ValueError says why it isn't trusted."""
    if not data or len(data) > MAX_MANIFEST or not sig or len(sig) > MAX_SIG:
        raise ValueError("The update file has the wrong size.")
    try:
        signed = json.loads(sig.decode("utf-8"))
        key, signature = KEYS.get(signed["key"]), base64.b64decode(signed["sig"], validate=True)
    except (ValueError, KeyError, TypeError, AttributeError, binascii.Error):
        raise ValueError("The update signature can't be read.") from None
    if not key or not verify(bytes.fromhex(key), data, signature):
        raise ValueError("The update file isn't signed by LucidaraSoft.")
    try:
        manifest = json.loads(data.decode("utf-8"))
    except ValueError:
        raise ValueError("The update file can't be read.") from None
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not (isinstance(files, dict) and manifest.get("format") == 1 and version_tuple(manifest.get("version"))
            and all(isinstance(f, dict) and isinstance(f.get("name"), str) and FILE_NAME.fullmatch(f["name"])
                    and isinstance(f.get("size"), int) and 0 < f["size"] <= MAX_FILE
                    and isinstance(f.get("sha256"), str) and SHA256.fullmatch(f["sha256"]) for f in files.values())):
        raise ValueError("The update file is not in a known format.")
    notes = [str(line)[:300] for line in manifest["notes"][:40]] if isinstance(manifest.get("notes"), list) else []
    needed = manifest.get("needed") if isinstance(manifest.get("needed"), list) else []
    url = manifest.get("url") if isinstance(manifest.get("url"), str) and manifest["url"].startswith("https://") else ""
    return {"version": manifest["version"], "build": str(manifest.get("build", ""))[:40], "url": url,
            "published": manifest["published"] if isinstance(manifest.get("published"), (int, float)) else 0,
            "notes": notes, "sections": note_groups(manifest.get("sections"), notes),
            "level": manifest.get("level") if manifest.get("level") in LEVELS else "normal",
            "reason": str(manifest.get("reason") or "")[:200],
            "needed": [{"below": n["below"], "level": n["level"], "reason": str(n.get("reason") or "")[:200]}
                       for n in needed if isinstance(n, dict) and version_tuple(n.get("below")) and n.get("level") in LEVELS],
            "files": {kind: {k: f[k] for k in ("name", "size", "sha256")} for kind, f in files.items()}}


def level_for(manifest, version):
    """How much the newest release matters to someone on `version`: (level, reason). A level stays for versions
    below the one that brought it (`needed`), so a later normal release still says "critical" to them."""
    found = [(manifest["level"], manifest["reason"])]
    found += [(n["level"], n["reason"]) for n in manifest["needed"] if newer(n["below"], version)]
    return max(found, key=lambda pair: LEVELS.index(pair[0]))


def policy(*, auto, can, level, age, downloaded, limited_now, admin, busy, view_age, ready_age, later_until, now, tries,
           slot=0, night=False, hour=0):
    """What automatic updates do now: "idle", "download", "wait" (for a calm moment), "install" or "countdown".
    age: seconds since the newest release; view_age: since a page last asked for the state; ready_age: since the
    download; slot: this copy's own extra wait (0 to a day, see Updater.slot); night: server mode, which installs only
    from 2 to 5 am (`hour`, server time), when nobody watches, except a critical release.
    A normal release waits a day, then this copy's slot: installs spread over the second day (a staged rollout, like
    browsers and app stores do), so a bad release can be pulled before most copies get it. A fix released meanwhile
    is the newest release, so the wait starts again for it and the bad one is skipped; never an older version.
    Important and critical releases don't wait."""
    if not auto or not can or tries >= 2 or (later_until and now < later_until):
        return "idle"
    if level == "normal" and age < DAY + slot:
        return "idle"
    if not downloaded:
        return "idle" if limited_now else "download"
    if admin:                                    # Windows asks for administrator approval: the person clicks
        return "idle"
    if busy or night and level != "critical" and not NIGHT[0] <= hour < NIGHT[1]:
        return "wait"
    if view_age >= CALM:
        return "install"
    return "countdown" if ready_age >= WAIT[level] else "wait"


def later_until(later, latest):
    """Until when a "Later" choice (settings "update_later") quiets the newest release `latest` (0 when none; a skipped
    normal version: forever)."""
    if not latest or not isinstance(later, dict) or later.get("version") != latest["version"]:
        return 0
    if later.get("skip") and latest["level"] == "normal":
        return float("inf")
    until = later.get("until", 0)
    return until if isinstance(until, (int, float)) else 0


def installed_for(folder):
    """"user" or "all" when the Windows installer put ClarityNet in `folder` (for this user or everyone), else ""."""
    try:
        import winreg
    except ImportError:
        return ""
    places = ((winreg.HKEY_CURRENT_USER, 0, "user"), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, "all"),
              (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, "all"))
    for root, view, mode in places:
        try:
            with winreg.OpenKey(root, UNINSTALL_KEY, 0, winreg.KEY_READ | view) as key:
                location = winreg.QueryValueEx(key, "InstallLocation")[0]
        except OSError:
            continue
        if os.path.normcase(os.path.normpath(location)) == os.path.normcase(os.path.normpath(str(folder))):
            return mode
    return ""


def _editable():
    """An editable pip install (pip install -e): a source checkout in disguise."""
    if metadata is None:
        return False
    try:
        text = metadata.distribution("claritynet").read_text("direct_url.json") or "{}"
        return bool(json.loads(text).get("dir_info", {}).get("editable"))
    except (metadata.PackageNotFoundError, ValueError, AttributeError):
        return False


def _way(name, command="", tool="", also=""):
    return {"how": name, "command": command, "tool": tool, "also": also}


def how():
    """How this copy was installed, so how it updates: {"how", "command", "tool", "also"}. "how" is installer-user,
    installer-all, pyz or pip (it updates itself), systemd (the Linux service: its root helper installs), folder
    (download it again), managed (run `command`, from `tool`), docker (`command`, or `also` with docker run),
    home-assistant (no checks: it updates the add-on), or source (no checks). CLARITYNET_INSTALL is set by the
    Docker image, the Home Assistant add-on and the service's unit."""
    env = os.environ.get("CLARITYNET_INSTALL", "").strip().lower()
    if env == "docker":
        return _way("docker", DOCKER[0], "Docker", DOCKER[1])
    if env == "home-assistant":
        return _way("home-assistant", "", "Home Assistant")
    if not version_tuple(__version__):
        return _way("source")
    if env == "systemd":
        return _way("systemd", "", "systemd")
    kind, path = program()
    if kind == "frozen":
        mode = installed_for(path.parent)
        return _way(f"installer-{mode}" if mode else "folder")
    if kind == "checkout":
        return _way("source")
    if kind == "pyz":
        return _way("pyz" if os.access(path.parent, os.W_OK) else "folder")
    if _editable():
        return _way("source")
    prefix, has_pip = Path(sys.prefix), util.find_spec("pip") is not None
    if (prefix / "uv-receipt.toml").is_file():
        return _way("managed", "uv tool upgrade claritynet", "uv")
    if (prefix / "pipx_metadata.json").is_file() and not has_pip:
        return _way("managed", "pipx upgrade claritynet", "pipx")
    if sys.prefix == sys.base_prefix and (Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED").is_file():
        return _way("managed", "pip install -U claritynet", "your system's Python")
    if not has_pip or not os.access(path.parent, os.W_OK):
        return _way("managed", "pip install -U claritynet", "Python")
    return _way("pip")


def file_kind(way):
    """The file of a release this way installs: installer, pyz or wheel ("" for none). The Linux service takes the
    one it was set up with: the .pyz in /opt/claritynet/, else the wheel (pipx --global)."""
    if way == "systemd":
        return "pyz" if program()[0] == "pyz" else "wheel"
    return FILE_FOR.get(way, "")


def read_result():
    """What the service's update helper did last (RESULT): {"time", "from", "to", "ok", "text", "request"}, or {}."""
    try:
        if RESULT.stat().st_size > MAX_MANIFEST:
            return {}
        result = json.loads(RESULT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return result if isinstance(result, dict) and isinstance(result.get("time"), (int, float)) else {}


def self_test():
    """The start-up test, run before an update replaces anything and by the release job: every module imports,
    the page builds, and this computer's devices.json loads (a copy). Returns the exit code, 0 when all is well."""
    try:
        from . import cli, scanner, server  # noqa: F401  (importing them is part of the test)
        from .store import Store, store_file
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "devices.json"
            if store_file().is_file():
                shutil.copyfile(store_file(), copy)
            page = server.page_for(scanner.Scanner(store=Store(copy).load()).snapshot())
        if "/*APP_JS*/" in page or "</html>" not in page:
            raise ValueError("the page is incomplete")
    except (ImportError, OSError, ValueError, LookupError, TypeError, AttributeError, ScanError) as problem:
        print(f"Self-test failed: {type(problem).__name__}: {problem}")
        return 1
    print("ok")
    return 0


def allowed(url):
    """Requests and redirects go only to GitHub over HTTPS (or to a local test build's own server)."""
    parts, home = urllib.parse.urlsplit(url), urllib.parse.urlsplit(SOURCE)
    host = parts.hostname or ""
    if parts.scheme == home.scheme and host == home.hostname:
        return True
    return parts.scheme == "https" and (host == "github.com" or host.endswith(".githubusercontent.com"))


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed(newurl):
            raise urllib.error.URLError("an update link led somewhere unexpected")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_Redirects)


def _open(url):
    if not allowed(url):
        raise urllib.error.URLError("an update link led somewhere unexpected")
    return OPENER.open(urllib.request.Request(url, headers={"User-Agent": f"ClarityNet/{__version__}"}), timeout=TIMEOUT)


def fetch(url, limit):
    """The bytes at `url`, at most `limit` of them (more raises ValueError)."""
    with _open(url) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The update file is too big.")
    return data


def why(problem):
    """A network problem in a few plain words."""
    reason = getattr(problem, "reason", problem)
    if isinstance(problem, urllib.error.HTTPError):
        return f"GitHub didn't answer ({problem.code})"
    if isinstance(reason, socket.gaierror):
        return "No internet connection"
    if isinstance(reason, (socket.timeout, TimeoutError)):
        return "GitHub didn't answer in time"
    if isinstance(reason, ssl.SSLError):
        return "The secure connection failed"
    return "Couldn't reach GitHub"


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def restart_args(argv):
    """The arguments the program starts again with: the same, without --update, and never opening a browser."""
    return [arg for arg in argv if arg not in ("--update", "--no-browser")] + ["--no-browser"]


def switch_plan(way, file, argv, here=None, restart=True):
    """What replaces this copy with the downloaded `file` (pure, for tests). Run after the clean stop:
    {"wait": process ids to wait for, "replace": [new, old] file or None, "run": a command (pip) or None,
     "start": the command that starts ClarityNet again (None: don't), "log": the install log,
     "shell": a cmd.exe line for the Windows installer or None, "exec": True when Linux and macOS replace this process}."""
    log = str(updates_dir() / "install.log")
    start = start_command(restart_args(argv)) if restart else None
    plan = {"wait": [os.getpid()], "replace": None, "run": None, "start": start, "log": log, "shell": None,
            "exec": restart and SYSTEM != "Windows" and way in ("pyz", "pip")}
    _, path = here or program()
    if way in ("installer-user", "installer-all"):
        mode = "/CURRENTUSER" if way == "installer-user" else "/ALLUSERS"
        plan["shell"] = f'start "" /wait "{file}" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOCANCEL {mode} /LOG="{log}"'
        if start:
            plan["shell"] += ' & start "" ' + " ".join(f'"{part}"' for part in start)
    elif way == "pyz":
        plan["replace"] = [str(path.with_name(path.name + ".new")), str(path)]
    elif way == "pip":
        user = sys.prefix == sys.base_prefix and str(path).startswith(site.getusersitepackages())
        plan["run"] = [sys.executable, "-m", "pip", "install", "--no-deps", "--disable-pip-version-check", "--no-input",
                       *(["--user"] if user else []), str(file)]
        info = next(path.parent.glob("claritynet-*.dist-info"), None)
        plan["keep"], plan["keep_to"] = [str(p) for p in (path, info) if p], str(updates_dir() / "old")
        if Path(sys.argv[0]).suffix.lower() == ".exe":      # Windows: the claritynet.exe launcher keeps its file busy
            plan["wait"].append(os.getppid())
            plan["unlock"] = [str(Path(sys.argv[0]).resolve())]
    return plan


def service_settings(path=None):
    """The service's own choices a night run needs (automatic updates, rollout slot, Later), read only: the file
    belongs to the service's user, so no link is followed, nothing waits on a pipe, and nothing is written."""
    path = path or os.path.join(SERVICE_DATA, "devices.json")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                return {}
            settings = json.loads(file.read(MAX_STORE).decode("utf-8")).get("settings")
    except (OSError, ValueError, AttributeError, RecursionError):
        return {}
    return settings if isinstance(settings, dict) else {}


def write_result(**fields):
    """Note what the helper did (RESULT) for the service to read: a temp file in the helper's own folder, then a rename."""
    temp = RESULT.with_name(RESULT.name + ".tmp")
    temp.write_text(json.dumps({"time": round(time.time()), "from": __version__, **fields}), encoding="utf-8")
    os.chmod(temp, 0o644)
    os.replace(temp, RESULT)


def service_update(asked=False):
    """claritynet --update --service-update: the Linux service's update helper, run as root by systemd when the
    service writes UPDATE_REQUEST (claritynet-update.path) and every night (the timer), with SERVICE_CACHE as its data
    folder. It trusts nothing the service wrote: it checks and downloads into its own folder, verifies the signature
    and SHA-256, tests the new version, swaps it in (the .pyz, or pipx --global) and restarts the service. A night run
    with no new request installs only when automatic updates are on and the release is due (policy). `asked`:
    sudo claritynet --update, an install now. Writes RESULT. Exit code."""
    if fcntl is None:
        return 1
    cache_dir().chmod(0o755)                      # the service reads RESULT here
    with open(cache_dir() / "lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:                           # a request while an update runs: that one checks anyway
            say("Update: another update is already running.")
            return 0
        return _service_update(asked)


def _service_update(asked):
    from .store import Store, store_file
    try:
        request = os.lstat(UPDATE_REQUEST).st_mtime
    except OSError:
        request = 0
    handled = read_result().get("request")      # the request the helper answered last
    asked = asked or request > (handled if isinstance(handled, (int, float)) else 0)
    store = Store(store_file()).load()            # the helper's own, in SERVICE_CACHE: never the service's file
    updater, (kind, path) = Updater(store, server=True), program()
    updater.way, updater.kind = _way("pyz" if kind == "pyz" else "pip"), file_kind("systemd")
    if not updater.check(manual=True):
        write_result(ok=False, request=request, to="", text=updater.problem["text"] if updater.problem else "Couldn't check for updates.")
        return 1
    latest = updater.latest()
    if not latest or not updater.entry():
        say(f"Update: ClarityNet {__version__} is the latest version." if not latest else "Update: this release has no file for this install.")
        write_result(ok=latest is None, request=request, to=__version__, text="" if not latest else "This release has no file for this install.")
        return 0 if not latest else 1
    if not asked:
        settings, now, tries = service_settings(), time.time(), store.settings.get("update_tries") or {}
        slot = settings.get("update_slot")
        decision = policy(auto=settings.get("updates") is not False, can=True, level=latest["level"], age=now - latest["published"],
                          downloaded=True, limited_now=False, admin=False, busy=False, view_age=CALM, ready_age=0,
                          later_until=later_until(settings.get("update_later"), latest), now=now,
                          tries=tries.get("count", 0) if tries.get("version") == latest["version"] else 0,
                          slot=slot if isinstance(slot, int) else DAY, night=True, hour=time.localtime(now).tm_hour)
        if decision != "install":
            say(f"Update: ClarityNet {latest['version']} is available. Automatic updates are on, so it installs at night.")
            return 0
    backup = cache_dir() / "claritynet-before.pyz"
    try:
        updater.install(updater.download(), automatic=not asked)      # the start-up test, before anything changes
        if kind == "pyz":
            shutil.copyfile(path, backup)
            new = path.with_name(path.name + ".new")
            shutil.copyfile(updater.file, new)
            os.chmod(new, 0o644)
            os.replace(new, path)
        else:
            pipx = shutil.which("pipx")
            if not pipx:
                raise UpdateError("failed", "pipx isn't installed, so the update can't be installed. Install pipx, or use "
                                  "claritynet.pyz in /opt/claritynet/.")
            code, output = run([pipx, "install", "--global", "--force", str(updater.file)], timeout=600)
            if code != 0:
                raise UpdateError("failed", "pipx couldn't install the update. Nothing was changed.", output[-2000:])
    except UpdateError as problem:
        say(f"Update failed: {problem.text} {problem.details}".strip(), "WARN")
        write_result(ok=False, request=request, to=latest["version"], text=problem.text)
        return 1
    except OSError as problem:
        say(f"Update failed: {problem}", "WARN")
        write_result(ok=False, request=request, to=latest["version"], text="The new version couldn't be put in place. Nothing was changed.")
        return 1
    write_result(ok=True, request=request, to=latest["version"], text="")      # before the restart: the new version reads it
    ok, text = restart_service(backup if kind == "pyz" else None, latest["version"])
    if not ok:
        write_result(ok=False, request=request, to=latest["version"], text=text)
    say(f"Update: {text}" if text else f"Update: now ClarityNet {latest['version']}.", "INFO" if ok else "WARN")
    return 0 if ok else 1


def restart_service(backup, version):
    """Start the service on the new version, and check that it stays up (STARTED seconds, no automatic restart). If it
    doesn't, the .pyz from before goes back. (ok, text for the page)."""
    run(["systemctl", "restart", "claritynet"], timeout=90)
    time.sleep(STARTED)                           # one wait, not a polling loop: a crash shows by then
    _, shown = run(["systemctl", "show", "claritynet", "-p", "ActiveState", "-p", "NRestarts"])
    facts = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    if facts.get("ActiveState") == "active" and facts.get("NRestarts", "0") == "0":
        return True, ""
    if backup:
        path = program()[1]
        shutil.copyfile(backup, path.with_name(path.name + ".new"))      # next to it, so the swap is one rename
        os.replace(path.with_name(path.name + ".new"), path)
        run(["systemctl", "restart", "claritynet"], timeout=90)
        return False, f"ClarityNet {version} didn't start, so the version from before is back."
    return False, (f"ClarityNet {version} didn't start. Install the version from before with: "
                   f"sudo pipx install --global --force claritynet=={__version__}")


class Updater:
    """Checks, downloads and installs updates for this copy. The page reads state() and acts through act(); the
    thread from start() checks once a day and, with automatic updates on, installs at a calm moment.
    `checks`: False with --no-update-check; `locked`: True/False when CLARITYNET_UPDATES decided for this run;
    `server`: server mode (installs at night)."""

    def __init__(self, store, checks=True, locked=None, demo=False, server=False):
        self.store, self.checks, self.locked, self.demo, self.server = store, checks, locked, demo, server
        self.way = _way("demo") if demo else how()
        self.kind = "pyz" if demo else file_kind(self.way["how"])      # the release file this copy needs
        self.lock, self._checking = threading.RLock(), threading.Lock()
        self.status, self.problem, self.progress = "idle", None, None    # problem: {"kind", "text", "details"}
        self.manifest, self.file, self.ready_at = None, None, None
        self.failures, self.system_limited, self.countdown_at = 0, (None, ""), None
        self.countdown_due = None                 # the same moment as countdown_at (shown), monotonic (for the waits)
        self.last_view = time.monotonic()
        self.busy = None                          # set by cli: True while a scan or "Find it" runs
        self.on_install = None                    # set by cli: stops the program cleanly (the server, then main)
        self.on_new = None                        # set by cli: told of each new version once (Scanner.new_version)
        self.switch_ready, self.shown_version = False, __version__
        self.asked_at = None                      # the Linux service: when it asked the system's helper to install
        self._wake, self._cancel = threading.Event(), threading.Event()
        self._install_after, self._automatic, self._told, self._alerted = False, False, "", 0.0
        if demo:
            self._demo_seed()
        else:
            self._load_cached()
            self._pending()

    # ---- what the page shows ----

    def auto(self):
        return self.locked if self.locked is not None else bool(self.store.settings.get("updates", True))

    def entry(self):
        """The file this copy needs from the newest release, or None."""
        m = self.manifest
        return m["files"].get(self.kind) if m else None

    def latest(self):
        """The newest release when it is newer than this copy (with its level for this copy), else None."""
        m = self.manifest
        demo_newer = self.demo and m and m["version"] != self.shown_version        # the demo runs a source version
        if not m or not (newer(m["version"], self.shown_version) or demo_newer):
            return None
        level, reason = level_for(m, self.shown_version)
        entry = self.entry()
        return {"version": m["version"], "published": m["published"], "notes": m["notes"], "sections": m["sections"], "url": m["url"],
                "size": entry["size"] if entry else 0, "level": level, "reason": reason}

    def slot(self):
        """This copy's place in the staged rollout: 0 to a day, picked at random once and kept, so the copies of all
        users spread out over the day after a release has waited its first day."""
        slot = self.store.settings.get("update_slot")
        if not isinstance(slot, int):
            slot = random.randint(0, DAY)
            self.store.set_update(update_slot=slot)
        return slot

    def limited_now(self):
        """Limited data on this network: the person's choice for it (Settings > Networks), else what the system says."""
        choice = self.store.limited_choice()
        return choice if choice is not None else self.system_limited[0] is True

    def can(self):
        """This copy can install the newest release itself (or, the Linux service, have the system do it). Not an
        all-users Windows install in server mode: it may run with nobody signed in to approve the installer."""
        if self.server and self.way["how"] == "installer-all":
            return False
        return self.way["how"] in (*FILE_FOR, "systemd", "demo") and self.entry() is not None

    def downloaded(self):
        if self.way["how"] == "systemd":          # nothing to download here: the system's helper does it
            return True
        return self.file is not None and self.file.is_file() if not self.demo else self.file is not None

    def later_until(self, latest):
        return later_until(self.store.settings.get("update_later"), latest)

    def notice(self, latest):
        """The one notice the main page shows about updates, or None."""
        if self.store.settings.get("updated_to"):
            return "updated"
        if self.countdown_at:
            return "countdown"
        if not latest:
            return None
        if self.problem and self.problem["kind"] == "failed":
            return "failed"
        if self.later_until(latest) > time.time():
            return None
        if self.auto() and self.can():
            if self.way["how"] == "installer-all" and self.downloaded():
                return "ready"
            return "limited" if self.limited_now() and not self.downloaded() else None
        return "available"

    def state(self):
        with self.lock:
            latest, settings = self.latest(), self.store.settings
            updated = self.manifest if self.manifest and settings.get("updated_to") == self.manifest["version"] else None
            return {"how": self.way["how"], "command": self.way["command"], "tool": self.way["tool"], "also": self.way["also"],
                    "can": self.can(), "admin": self.way["how"] == "installer-all", "auto": self.auto(), "locked": self.locked is not None,
                    "server": self.server, "checks": self.checks and self.way["how"] != "home-assistant",
                    "checked": settings.get("update_checked", 0), "status": self.status,
                    "problem": self.problem, "progress": self.progress, "latest": latest, "ready": self.downloaded(),
                    "limited": self.limited_now(), "system_limited": list(self.system_limited), "later": settings.get("update_later"), "notice": self.notice(latest),
                    "countdown": self.countdown_at, "updated": settings.get("updated_to", ""),
                    "notes": updated["notes"] if updated else [], "sections": updated["sections"] if updated else []}

    def viewed(self):
        """A page asked for the state (someone is looking)."""
        self.last_view = time.monotonic()

    # ---- what the person does ----

    def act(self, data):
        """An action from the page or the tray: {"action": check | download | install | cancel | later | seen}."""
        action = data.get("action")
        if action == "check":
            self.check(manual=True)
        elif action in ("download", "install"):
            if not self.can():
                raise ScanError("This copy can't update itself.")
            self.begin(install=action == "install")
        elif action == "cancel":
            self._cancel.set()
        elif action == "later":
            self.later(data.get("for"))
        elif action == "seen":
            self.store.set_update(updated_to="")
        else:
            raise ValueError(action)

    def later(self, choice, now=None):
        latest = self.latest()
        if not latest or choice not in LATER_FOR[latest["level"]]:
            raise ScanError("That choice isn't available for this update.")
        now = now or time.time()
        self.countdown_at = None
        self.store.set_update(update_later={"version": latest["version"], "until": round(now + LATER[choice]),
                                            "skip": choice == "skip"})

    # ---- checking ----

    def check(self, manual=False):
        """Ask GitHub for the newest release. True when it answered (or has no update file yet)."""
        if self.demo:
            time.sleep(0.8)
            return True
        if self.way["how"] == "home-assistant":   # Home Assistant updates the add-on
            return True
        with self._checking:
            try:
                data = fetch(f"{SOURCE}/latest/download/{MANIFEST}", MAX_MANIFEST)
                sig = fetch(f"{SOURCE}/latest/download/{MANIFEST}.sig", MAX_SIG)
                manifest = read_manifest(data, sig)
            except urllib.error.HTTPError as problem:
                problem.close()                   # an HTTP error holds its answer open
                if problem.code != 404:
                    return self._failed(why(problem), manual)
                data = sig = manifest = None      # the newest release has no update file: nothing to offer
            except ValueError as problem:
                with self.lock:
                    self.problem = {"kind": "unsafe", "text": str(problem), "details": ""}
                return False
            except OSError as problem:
                return self._failed(why(problem), manual)
            with self.lock:
                self.failures = 0
                if self.problem and self.problem["kind"] in ("check", "unsafe"):
                    self.problem = None
                if manifest is None or not self.manifest or manifest["version"] != self.manifest["version"]:
                    self.file, self.ready_at = None, None
                self.manifest = manifest
            if data:
                self._save_cached(data, sig)
            self.store.set_update(update_checked=round(time.time()))
            return True

    def _failed(self, text, manual):
        with self.lock:
            self.failures += 1
            if manual or self.failures >= 3:
                self.problem = {"kind": "check", "text": text, "details": ""}
        return False

    def _save_cached(self, data, sig):
        folder = updates_dir()
        try:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / MANIFEST).write_bytes(data)
            (folder / (MANIFEST + ".sig")).write_bytes(sig)
        except OSError:
            pass

    def _load_cached(self):
        """The manifest of the last check, checked again, so a restart knows at once (and has the notes)."""
        folder = updates_dir()
        try:
            self.manifest = read_manifest((folder / MANIFEST).read_bytes(), (folder / (MANIFEST + ".sig")).read_bytes())
        except (OSError, ValueError):
            return
        entry = self.entry()
        if entry and (folder / entry["name"]).is_file() and sha256_of(folder / entry["name"]) == entry["sha256"]:
            self.file, self.ready_at = folder / entry["name"], time.monotonic()

    # ---- downloading and installing ----

    def begin(self, install):
        """Download (and then install) in the background; a second call while one runs only adds the install."""
        with self.lock:
            self._install_after = self._install_after or install
            if self.status in ("downloading", "verifying", "installing"):
                return
            if self.way["how"] == "systemd":      # the service downloads nothing: the system's helper does it all
                self.status, self.problem, self._install_after = "verifying", None, False
                threading.Thread(target=self._install_now, args=(False,), daemon=True).start()
                return
            self.status, self.problem, self._automatic = "downloading", None, False
            self._cancel.clear()
        threading.Thread(target=self._work, daemon=True).start()

    def _work(self):
        try:
            path = self._demo_download() if self.demo else self.download()
            if self._install_after:
                self.install(path)
            else:
                with self.lock:
                    self.status = "idle"
        except Cancelled:
            with self.lock:
                self.status, self.progress, self._install_after = "idle", None, False
        except UpdateError as problem:
            with self.lock:
                self.status, self.progress, self._install_after = "idle", None, False
            self._failed_update(problem)

    def download(self):
        """The file for this copy, downloaded and checked (size and SHA-256 from the signed manifest)."""
        entry, version = self.entry(), self.manifest["version"]
        folder = updates_dir()
        target, part = folder / entry["name"], folder / (entry["name"] + ".part")
        if self.downloaded() and self.file == target:
            return target
        try:
            folder.mkdir(parents=True, exist_ok=True)
            for old in folder.iterdir():          # earlier downloads
                if old.name.startswith(("ClarityNet-Setup-", "claritynet-")) and old.name != entry["name"]:
                    old.unlink()
        except OSError:
            pass
        digest, done, shown = hashlib.sha256(), 0, 0.0
        self.progress = [0, entry["size"]]
        try:
            with _open(f"{SOURCE}/download/v{version}/{entry['name']}") as response, part.open("wb") as out:
                while True:
                    if self._cancel.is_set():
                        raise Cancelled
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    done += len(chunk)
                    if done > entry["size"]:
                        raise UpdateError("unsafe", UNSAFE)
                    digest.update(chunk)
                    out.write(chunk)
                    if time.monotonic() - shown >= 0.5:      # the state changes at most twice a second
                        self.progress, shown = [done, entry["size"]], time.monotonic()
        except (Cancelled, UpdateError):
            part.unlink(missing_ok=True)
            raise
        except OSError as problem:
            if isinstance(problem, urllib.error.HTTPError):
                problem.close()                   # an HTTP error holds its answer open
            part.unlink(missing_ok=True)
            space = getattr(problem, "errno", None) == 28 or getattr(problem, "winerror", None) == 112
            text = f"Not enough free space to download the update ({entry['size'] // 1048576 or 1} MB)." if space \
                else f"The download didn't finish ({why(problem)})."
            raise UpdateError("download", text) from None
        if done != entry["size"] or digest.hexdigest() != entry["sha256"]:
            part.unlink(missing_ok=True)
            raise UpdateError("unsafe", UNSAFE)
        os.replace(part, target)
        with self.lock:
            self.file, self.ready_at, self.progress = target, time.monotonic(), None
        return target

    def install(self, path, automatic=False):
        """Test the new version, then stop this program cleanly (on_install); cli then calls finish()."""
        with self.lock:
            self.status = "verifying"
        if self.way["how"] in ("pyz", "pip"):
            cmd = [sys.executable, str(path), "--self-test"] if self.way["how"] == "pyz" else [sys.executable, "-I", "-c", WHEEL_TEST, str(path)]
            code, output = run(cmd, timeout=120, env=dict(os.environ, CLARITYNET_DATA=str(cache_dir())))   # tests this run's devices.json
            if code != 0:
                raise UpdateError("test", "The new version didn't pass its start-up test. Nothing was changed.", output[-2000:])
        if automatic:
            tries = self.store.settings.get("update_tries") or {}
            count = tries.get("count", 0) + 1 if tries.get("version") == self.manifest["version"] else 1
            self.store.set_update(update_tries={"version": self.manifest["version"], "count": count})
        if self.way["how"] == "systemd" and not self.demo:
            return self._ask_system()
        with self.lock:
            self.status, self.switch_ready, self.countdown_at = "installing", True, None
        say(f"Update: installing ClarityNet {self.manifest['version']}. It is back in a few seconds.")
        time.sleep(SHOW)                          # once: a page that is open shows "Updating" before the program stops
        if self.demo:
            threading.Thread(target=self._demo_installed, daemon=True).start()
        elif self.on_install:
            self.on_install()

    def finish(self, argv, restart=True):
        """After the clean stop (the server closed, devices.json written): keep a copy of the data, note what is
        being done, and switch to the new version. Linux and macOS replace this process; Windows starts a helper
        and returns (the caller then exits). restart=False (claritynet --update with nothing running): install
        here and now, and return whether it worked."""
        from .store import store_file
        folder, to, data = updates_dir(), self.manifest["version"], store_file()
        try:
            for old in folder.glob("devices-before-*.json"):
                old.unlink()
            if data.is_file():
                shutil.copyfile(data, folder / f"devices-before-{to}.json")
            if restart:
                (folder / "pending.json").write_text(json.dumps({"from": __version__, "to": to, "how": self.way["how"],
                                                                 "started": round(time.time())}), encoding="utf-8")
            Path(self.log).write_text(f"ClarityNet {__version__} -> {to} ({self.way['how']})\n", encoding="utf-8")
        except OSError:
            pass
        plan = switch_plan(self.way["how"], self.file, argv, restart=restart)
        if plan["replace"]:                       # the new file next to the old one, so the swap is one rename
            shutil.copyfile(self.file, plan["replace"][0])
        if plan["shell"]:
            flags = NO_WINDOW | 0x00000200        # no console window, and not stopped with this process
            subprocess.Popen(f'cmd.exe /d /s /c "{plan["shell"]}"', creationflags=flags, close_fds=True)
            return True
        if plan["exec"] or not restart:
            return self._exec(plan)
        subprocess.Popen([sys.executable, "-I", "-c", HELPER, json.dumps(plan)], creationflags=NO_WINDOW | 0x00000200, close_fds=True)
        return True

    def _ask_system(self):
        """The Linux service can't change its own program files: write the request file, which starts the root
        helper (claritynet-update.path). The file only means "please check now": the helper reads nothing from it,
        checks and verifies the release itself, installs it and restarts the service."""
        request = updates_dir() / "request"
        try:
            request.parent.mkdir(parents=True, exist_ok=True)
            request.write_text(f"{round(time.time())}\n", encoding="utf-8")
        except OSError as problem:
            raise UpdateError("failed", "ClarityNet couldn't ask the system to install the update.", str(problem)) from None
        with self.lock:
            self.status, self.asked_at, self.countdown_at = "installing", time.time(), None
        say(f"Update: asked the system to install ClarityNet {self.manifest['version']}. The service starts again when it's done.")

    def _system_answer(self, now):
        """While the service waits for its helper: a failure it wrote, or no answer for SYSTEM_WAIT, ends the wait
        with the reason (the page shows it). Success needs nothing: the helper restarts the service."""
        result = read_result()
        if result.get("time", 0) >= self.asked_at - 1 and not result.get("ok"):
            text, details = str(result.get("text") or "The update didn't finish.")[:300], "See why with: journalctl -u claritynet-update"
        elif result.get("time", 0) >= self.asked_at - 1 and not newer(str(result.get("to")), __version__):
            text = details = ""                   # the helper found nothing newer to install
        elif now - self.asked_at > SYSTEM_WAIT:
            text = "The system didn't install the update. ClarityNet still runs and your data is safe."
            details = "See why with: journalctl -u claritynet-update (if there is no helper, add it with: sudo claritynet --service on)"
        else:
            return
        with self.lock:
            self.status, self.asked_at = "idle", None
            if text:
                self.problem = {"kind": "failed", "text": text, "details": details}
        if text:
            say(f"Update failed: {text}", "WARN")

    def _system_result(self):
        """At start, the Linux service: what its helper did while it was stopped, once (update_result): "updated"
        on the new version, the reason on the old one when the helper couldn't finish."""
        result = read_result()
        if not result or result["time"] == self.store.settings.get("update_result") or time.time() - result["time"] > DAY:
            return
        self.store.set_update(update_result=result["time"])
        if result.get("ok") and result.get("to") == __version__ and result.get("from") != __version__:
            self.store.set_update(updated_to=__version__, update_tries=None, update_later=None)
            say(f"Update: now ClarityNet {__version__}.")
        elif not result.get("ok") and result.get("from") == __version__ and result.get("to"):
            self.problem = {"kind": "failed", "text": str(result.get("text") or "The update didn't finish.")[:300],
                            "details": "See why with: journalctl -u claritynet-update"}

    @property
    def log(self):
        return str(updates_dir() / "install.log")

    def _exec(self, plan):
        """Linux and macOS (and claritynet --update): run the switch (HELPER) here and wait for it; then, when the
        program starts again, become the new program (same process id). Returns whether the new version is in place."""
        steps = dict(plan, wait=[], unlock=[], start=None)
        done = subprocess.run([sys.executable, "-I", "-c", HELPER, json.dumps(steps)], timeout=600)
        if plan["start"]:
            os.execv(plan["start"][0], plan["start"])
        return done.returncode == 0

    def _pending(self):
        """What the last update did, read once at start: "updated" on the new version, a problem on the old one."""
        if self.way["how"] == "systemd":
            return self._system_result()
        path = updates_dir() / "pending.json"
        try:
            note = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        path.unlink(missing_ok=True)
        if not isinstance(note, dict) or time.time() - note.get("started", 0) > DAY:
            return
        if note.get("to") == __version__:
            self.store.set_update(updated_to=__version__, update_tries=None, update_later=None)
            say(f"Update: now ClarityNet {__version__}.")
        elif note.get("from") == __version__:
            try:
                details = "\n".join((updates_dir() / "install.log").read_text(encoding="utf-8", errors="replace").splitlines()[-20:])
            except OSError:
                details = ""
            self.problem = {"kind": "failed", "details": details,
                            "text": f"The update to {note.get('to')} didn't finish. ClarityNet {__version__} still runs and your data is safe."}
            say(self.problem["text"], "ERROR")

    # ---- the daily check and automatic updates ----

    def start(self):
        if self.way["how"] not in ("source", "home-assistant") and not self.demo:
            threading.Thread(target=self._loop, daemon=True).start()

    def wake(self):
        self._wake.set()

    def _first_wait(self, now):
        since = now - self.store.settings.get("update_checked", 0)
        return max(FIRST_CHECK[0], DAY - since) if 0 <= since < DAY else random.uniform(*FIRST_CHECK)

    def _loop(self):
        next_check = time.monotonic() + self._first_wait(time.time())
        while True:
            if self.checks and time.monotonic() >= next_check:
                ok = self.check()
                next_check = time.monotonic() + (DAY + random.uniform(0, HOUR) if ok else HOUR)
            self.step()
            wait = 60 if self.countdown_at is None else max(1.0, min(60, self.countdown_due - time.monotonic()))
            self._wake.wait(min(wait, max(1.0, next_check - time.monotonic())) if self.checks else wait)
            self._wake.clear()

    def step(self, now=None, mono=None):
        """One look at what automatic updates should do now (every minute, and after changes)."""
        now, mono = now or time.time(), mono or time.monotonic()
        self.system_limited = limited()           # asked at most every 10 minutes (system.limited keeps the answer)
        if self.asked_at:
            self._system_answer(now)
        latest = self.latest()
        if not latest or self.status != "idle":
            self.countdown_at = None
            return
        self._tell(latest, now)
        downloaded = self.downloaded()
        tries = self.store.settings.get("update_tries") or {}
        decision = policy(auto=self.auto(), can=self.can(), level=latest["level"], age=now - latest["published"],
                          downloaded=downloaded, limited_now=self.limited_now(), admin=self.way["how"] == "installer-all",
                          busy=bool(self.busy and self.busy()), view_age=mono - self.last_view,
                          ready_age=mono - (self.ready_at or mono), later_until=self.later_until(latest), now=now,
                          tries=tries.get("count", 0) if tries.get("version") == latest["version"] else 0, slot=self.slot(),
                          night=self.server, hour=time.localtime(now).tm_hour)
        if decision == "download":
            self.begin(install=False)
        elif decision == "install" or (decision == "countdown" and self.countdown_at
                                       and (mono >= self.countdown_due or mono - self.last_view >= HIDDEN)):
            self._automatic_install()
        elif decision == "countdown":
            if not self.countdown_at:             # the page counts down to countdown_at; the program to countdown_due
                self.countdown_at, self.countdown_due = round(now + COUNTDOWN), mono + COUNTDOWN
        else:
            self.countdown_at = None

    def _automatic_install(self):
        with self.lock:
            if self.status != "idle":
                return
            self.status = "verifying"
        threading.Thread(target=self._install_now, daemon=True).start()

    def _install_now(self, automatic=True):
        try:
            self.install(self.file, automatic=automatic)
        except UpdateError as problem:
            with self.lock:
                self.status = "idle"
            self._failed_update(problem)

    def _failed_update(self, problem):
        """A download or install that didn't work: the page shows why, and the terminal or log says it."""
        with self.lock:
            self.problem = {"kind": problem.kind, "text": problem.text, "details": problem.details}
        say(f"Update failed: {problem.text}", "WARN")

    def _tell(self, latest, now):
        """Once per version in the terminal or log (with the command, where one updates this copy); for a security fix
        with automatic updates off, once a day on the desktop."""
        if self._told != latest["version"]:
            self._told = latest["version"]
            command = self.way["command"] if not self.can() else ""
            how_to = (f" {DOCKER_RUN} With Docker Compose: {command}" if self.way["how"] == "docker"   # the command last: easy to copy
                      else f" Update with: {command}" if command else " (Settings, About and updates)")
            say(f"Update: ClarityNet {latest['version']} is available.{how_to}")
        if self.on_new and self.store.settings.get("update_alerted") != latest["version"]:
            self.store.set_update(update_alerted=latest["version"])     # once per version, across restarts too
            self.on_new(latest)
        if latest["level"] == "critical" and not (self.auto() and self.can()) and now - self._alerted >= DAY:
            self._alerted = now
            say(f"Update: ClarityNet {latest['version']} fixes a security problem. Please update.", "WARN")
            desktop_notify(f"ClarityNet {latest['version']} fixes a security problem", latest["reason"] or "Please update ClarityNet.")

    # ---- the demo: made-up updates, nothing downloaded or installed ----

    def _demo_seed(self):
        level = os.environ.get("CLARITYNET_DEMO_UPDATE", "normal")
        if level in ("current", "source", "home-assistant"):
            self.way = {"source": _way("source"), "home-assistant": _way("home-assistant", "", "Home Assistant")}.get(level, self.way)
            return
        self.way = {"command": _way("managed", "pipx upgrade claritynet", "pipx"), "docker": _way("docker", DOCKER[0], "Docker", DOCKER[1]),
                    "systemd": _way("systemd", "", "systemd")}.get(level, _way("demo"))
        reasons = {"important": "Fixes wrong online times after a restart.", "critical": "Fixes a security problem in the dashboard."}
        self.manifest = {"version": "1.2.0", "build": "", "url": "https://github.com/lucidarasoft/clarity-net/releases",
                         "published": time.time() - 2 * DAY, "level": level if level in LEVELS else "normal",
                         "reason": reasons.get(level, ""), "needed": [],
                         "notes": ["Updates install by themselves while the page is closed",
                                   "Choose Later: in an hour, tomorrow, or skip a version",
                                   "Limited data: no automatic downloads on a phone hotspot"],
                         "files": {"pyz": {"name": "claritynet-1.2.0.pyz", "size": 11534336, "sha256": "0" * 64}}}
        self.manifest["sections"] = note_groups(None, self.manifest["notes"])
        self.system_limited = (True, "Windows") if level == "limited" else (None, "")
        if level == "failed":
            self.problem = {"kind": "failed", "details": "Setup ended with exit code 2.",
                            "text": f"The update to 1.2.0 didn't finish. ClarityNet {__version__} still runs and your data is safe."}

    def _demo_download(self):
        size = self.entry()["size"]
        for step in range(1, 9):
            if self._cancel.wait(0.35):
                raise Cancelled
            self.progress = [size * step // 8, size]
        with self.lock:
            self.status, self.progress, self.file = "verifying", None, Path("demo")
        time.sleep(0.6)
        return self.file

    def _demo_installed(self):
        time.sleep(2.5)
        with self.lock:
            self.shown_version, self.status, self.switch_ready = self.manifest["version"], "idle", False
            self.store.set_update(updated_to=self.manifest["version"])
