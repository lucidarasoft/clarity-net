# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Things done to or for a device: live check, Wake-on-LAN, desktop alerts, open files, start at sign-in, and the
Linux system service."""

import os
import plistlib
import re
import socket
import stat
import subprocess
import sys
import threading
from pathlib import Path

from .system import NO_WINDOW, SYSTEM, ScanError, as_root, knock, local_ip, ping, run

DEFAULT_PORT = 8765                               # the dashboard's usual port (--port changes it)
SERVICE_FILE = Path("/etc/systemd/system/claritynet.service")    # the Linux service (--service on)
SERVICE_DATA = "/var/lib/claritynet"              # its data folder: systemd's StateDirectory, kept for its user
SYSTEMD = Path("/run/systemd/system")             # there when systemd runs this computer (sd_booted)
SERVICE_PORT = re.compile(r'"--port" "(\d+)"')    # the port in the unit's ExecStart line
SERVICE_CACHE = "/var/cache/claritynet-update"   # the update helper's own folder (root's; the service only reads it)
UPDATE_REQUEST = SERVICE_DATA + "/updates/request"   # the service writes it to ask for an update (update.Updater)
UPDATE_UNITS = ("claritynet-update.service", "claritynet-update.path", "claritynet-update.timer")
HARDENING = """\
DynamicUser=yes
StateDirectory=claritynet
UMask=0077
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
"""                                               # a user made for each start, with only ping and port 67 (DHCP names)


def probe(ip, rounds=3):
    """Check one device right now, a few times: a ping, or when it ignores pings, a knock on one port that
    phones or web pages listen on (a different one each try, never a burst)."""
    results = []
    for tried in range(rounds):
        reply = ping(ip)
        if reply:
            results.append({"ms": reply[0], "how": "ping"})
            continue
        state, took = knock(ip, (62078, 80, 443)[tried % 3], timeout=0.35)
        results.append({"ms": took, "how": "port"} if state else {"ms": None, "how": ""})
    return results


def desktop_notify(title, body):
    """Show a system notification, in the background. Quietly does nothing where it isn't supported.
    On Windows the text travels in environment variables, never inside the script."""
    if SYSTEM == "Windows":
        script = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
                  "$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
                  "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
                  "$t = $x.GetElementsByTagName('text');"
                  "$t.Item(0).AppendChild($x.CreateTextNode($env:CLARITYNET_TITLE)) | Out-Null;"
                  "$t.Item(1).AppendChild($x.CreateTextNode($env:CLARITYNET_BODY)) | Out-Null;"
                  "$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe';"
                  "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show("
                  "[Windows.UI.Notifications.ToastNotification]::new($x))")
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]
    elif SYSTEM == "Darwin":
        cmd = ["osascript", "-e", "on run argv", "-e", "display notification (item 2 of argv) with title (item 1 of argv)",
               "-e", "end run", title, body]
    else:
        cmd = ["notify-send", title, body]
    env = dict(os.environ, CLARITYNET_TITLE=title, CLARITYNET_BODY=body)
    threading.Thread(target=run, args=(cmd,), kwargs={"timeout": 30, "env": env}, daemon=True).start()


def open_on_computer(ip, what):
    """Open a device's shared files or a remote desktop session on this computer."""
    if what == "files":
        cmd = ["explorer", f"\\\\{ip}"] if SYSTEM == "Windows" else ["open" if SYSTEM == "Darwin" else "xdg-open", f"smb://{ip}"]
    elif what == "rdp" and SYSTEM == "Windows":
        cmd = ["mstsc", f"/v:{ip}"]
    else:
        raise ValueError
    try:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         creationflags=NO_WINDOW)
    except OSError:
        raise ScanError("This computer couldn't open that.") from None


def startup_file():
    """Where the sign-in entry lives: Windows Startup folder, macOS LaunchAgents, Linux (XDG) autostart."""
    home = Path.home()
    if SYSTEM == "Windows":
        roaming = Path(os.environ.get("APPDATA") or home / "AppData" / "Roaming")
        return roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "ClarityNet.cmd"
    if SYSTEM == "Darwin":
        return home / "Library" / "LaunchAgents" / "com.lucidarasoft.claritynet.plist"
    return Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "autostart" / "claritynet.desktop"


def startup_enabled():
    return startup_file().exists()


def program():
    """How this copy runs: ("frozen", ClarityNet.exe) for the Windows app, ("pyz", the file) for claritynet.pyz,
    ("checkout", run.py) for a source checkout, or ("package", the claritynet folder) when installed with pip or pipx."""
    here = Path(__file__).resolve().parents
    if getattr(sys, "frozen", False):
        return "frozen", Path(sys.executable)
    if here[1].is_file():
        return "pyz", here[1]
    if (here[2] / "run.py").exists():
        return "checkout", here[2] / "run.py"
    return "package", here[0]


def start_command(args):
    """The command that starts this copy of ClarityNet with `args`; on Windows with no console window."""
    kind, path = program()
    if kind == "frozen":                                            # the Windows app: ClarityNet.exe is the program
        return [str(path), *args]
    python = Path(sys.executable)
    if SYSTEM == "Windows" and python.with_name("pythonw.exe").exists():
        python = python.with_name("pythonw.exe")
    start = ["-m", "claritynet"] if kind == "package" else [str(path)]
    return [str(python), *start, *args]


def launch_command(port=DEFAULT_PORT):
    """The command that starts ClarityNet quietly on `port`, with no browser and (on Windows) no console window."""
    return start_command(["--no-browser", *([] if port == DEFAULT_PORT else ["--port", str(port)])])


def desktop_exec(cmd):
    """An Exec= value (freedesktop Desktop Entry spec). Each argument is quoted, with " ` $ and \\ escaped;
    then the whole value is escaped again as a string (\\ doubled), and % is doubled (it starts a field code)."""
    quoted = " ".join('"' + re.sub(r'(["`$\\])', r"\\\1", part) + '"' for part in cmd)
    return quoted.replace("\\", "\\\\").replace("%", "%%")


def set_startup(on, port=DEFAULT_PORT):
    """Start ClarityNet quietly on `port` when you sign in, or stop doing that. Returns what was done."""
    entry = startup_file()
    if not on:
        entry.unlink(missing_ok=True)
        return f"Removed {entry}"
    cmd = launch_command(port)
    if SYSTEM == "Windows":                       # a batch file: % starts a variable, so it is doubled
        text = '@start "" ' + " ".join(f'"{part}"' for part in cmd).replace("%", "%%") + "\r\n"
    elif SYSTEM == "Darwin":
        text = plistlib.dumps({"Label": "com.lucidarasoft.claritynet", "ProgramArguments": cmd, "RunAtLoad": True}).decode("utf-8")
    else:
        text = ("[Desktop Entry]\nType=Application\nName=ClarityNet\nComment=See every device on your local network\n"
                f"Exec={desktop_exec(cmd)}\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n")
    entry.parent.mkdir(parents=True, exist_ok=True)
    with entry.open("w", encoding="utf-8", newline="") as file:   # Path.write_text has no newline before 3.10
        file.write(text)
    return f"Added {entry}"


# ---- the Linux system service (--service on|off|status) ----

def systemd_exec(cmd):
    """An ExecStart= value (systemd.syntax): each argument in double quotes with \\ and " escaped, % doubled (it starts
    a specifier) and $ doubled (it starts a variable)."""
    return " ".join('"' + part.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'
                    for part in cmd)


def service_command(port=DEFAULT_PORT):
    """The command the service runs: this copy of ClarityNet in server mode, its data in SERVICE_DATA."""
    return start_command(["--server", "--data", SERVICE_DATA, *([] if port == DEFAULT_PORT else ["--port", str(port)])])


def service_unit(cmd):
    """The systemd unit that runs `cmd` at every boot, again after a crash, as a user made for each start with only
    the rights to ping and to hear the names devices give when they join (HARDENING)."""
    return ("# Made by claritynet --service on. Remove it with: sudo claritynet --service off\n"
            "[Unit]\nDescription=ClarityNet: see every device on your network\n"
            "Documentation=https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md\n"
            "Wants=network-online.target\nAfter=network-online.target\n\n"
            f"[Service]\nType=simple\nExecStart={systemd_exec(cmd)}\nEnvironment=CLARITYNET_INSTALL=systemd\n"
            f"Restart=on-failure\nRestartSec=5\nTimeoutStopSec=20\n{HARDENING}\n"
            "[Install]\nWantedBy=multi-user.target\n")


def update_units(cmd):
    """The three units that update the service, which can't change its own program files ({file name: text}):
    a root helper that runs `cmd` (claritynet --update --service-update), started when the service writes
    UPDATE_REQUEST (the path unit) and every night (the timer; the helper acts then only when automatic updates
    are on). The helper checks the signature itself: nothing the service writes is trusted."""
    made = "# Made by claritynet --service on. Remove it with: sudo claritynet --service off\n"
    return {
        "claritynet-update.service": made + (
            "[Unit]\nDescription=ClarityNet: install an update for the ClarityNet service\n"
            "Documentation=https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md#updates\n"
            "Wants=network-online.target\nAfter=network-online.target\n\n"
            f"[Service]\nType=oneshot\nExecStart={systemd_exec(cmd)}\nCacheDirectory=claritynet-update\nUMask=0022\n"
            "TimeoutStartSec=15min\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectKernelTunables=yes\n"
            "ProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n"),
        "claritynet-update.path": made + (
            "[Unit]\nDescription=ClarityNet: install an update when the dashboard asks\n\n"
            f"[Path]\nPathChanged={UPDATE_REQUEST}\nUnit=claritynet-update.service\n\n"
            "[Install]\nWantedBy=paths.target\n"),
        "claritynet-update.timer": made + (
            "[Unit]\nDescription=ClarityNet: look for an update at night\n\n"
            "[Timer]\nOnCalendar=*-*-* 02:30\nRandomizedDelaySec=1h\nUnit=claritynet-update.service\n\n"
            "[Install]\nWantedBy=timers.target\n"),
    }


def others_can_read(path):
    """Every user may read `path` (a folder: and open it) and open each folder above it, as the service's own user
    must."""
    try:
        path = Path(path).absolute()
        mode = os.stat(path).st_mode
        if not mode & stat.S_IROTH or stat.S_ISDIR(mode) and not mode & stat.S_IXOTH:
            return False
        return all(os.stat(folder).st_mode & stat.S_IXOTH for folder in path.parents)
    except OSError:
        return False


def program_files():
    """What the service needs to read: Python, and ClarityNet itself (the .pyz file, the checkout's run.py and code,
    or the installed package)."""
    kind, path = program()
    return [Path(sys.executable), path, *([Path(__file__).parent] if kind == "checkout" else [])]


def service_ready(root=True):
    """Raise ScanError, with nothing changed, where the service can't be set up: not Linux, no systemd, or (`root`)
    not run with sudo."""
    if SYSTEM != "Linux":
        raise ScanError("--service is for Linux. On this computer use --startup on.")
    if not SYSTEMD.is_dir():
        raise ScanError("This system doesn't use systemd. See the server guide for other ways.")
    if root and not as_root():
        raise ScanError("Run this with sudo.")


def service_installed():
    return SYSTEM == "Linux" and SERVICE_FILE.is_file()


def dashboard_address(port):
    """Where to open a server's dashboard from another device at home."""
    host = local_ip() or socket.gethostname().split(".")[0].lower() + ".local"
    return f"http://{host}:{port}"


def systemctl(*args):
    """Run systemctl; ScanError naming the step when it fails."""
    code, _ = run(["systemctl", *args], timeout=90)
    if code != 0:
        raise ScanError(f"systemctl {' '.join(args)} didn't work. See why with: journalctl -u claritynet")


def set_service(on, port=DEFAULT_PORT):
    """--service on: write the unit and its update units, then enable them and (re)start the service, so a second run
    with another port just updates it. --service off: stop them and remove the units; the data stays. Returns the
    lines to print."""
    service_ready()
    if not on:
        if not SERVICE_FILE.is_file():
            return ["The ClarityNet service is not installed."]
        run(["systemctl", "disable", "--now", "claritynet", *UPDATE_UNITS[1:]], timeout=90)    # already stopped: fine
        for name in ("claritynet.service", *UPDATE_UNITS):
            SERVICE_FILE.with_name(name).unlink(missing_ok=True)
        systemctl("daemon-reload")
        return ["Removed the ClarityNet service.", f"Your data stays in {SERVICE_DATA}.",
                f"To delete it too: sudo rm -r {SERVICE_DATA} /var/lib/private/claritynet {SERVICE_CACHE}"]
    if not all(map(others_can_read, program_files())):
        raise ScanError("The service can't read ClarityNet's program files (they are in a private folder). Install it "
                        "for every user with: sudo pipx install --global claritynet (pipx 1.5 or newer), or put "
                        "claritynet.pyz in /opt/claritynet/, then run this again.")
    cmd = service_command(port)
    if any(ord(char) < 32 for part in cmd for char in part):
        raise ScanError("ClarityNet's folder name has a line break in it. Move it, for example to /opt/claritynet/.")
    units = {SERVICE_FILE.name: service_unit(cmd), **update_units(start_command(["--update", "--service-update"]))}
    for name, text in units.items():
        with SERVICE_FILE.with_name(name).open("w", encoding="utf-8", newline="") as file:
            file.write(text)
        os.chmod(SERVICE_FILE.with_name(name), 0o644)
    for step in (("daemon-reload",), ("enable", "claritynet"), ("enable", "--now", *UPDATE_UNITS[1:]), ("restart", "claritynet")):
        systemctl(*step)
    return ["ClarityNet runs as a service now. It starts at every boot.", f"Dashboard: {dashboard_address(port)}",
            "See the setup code with: journalctl -u claritynet",
            "With Automatic updates on (Settings, About), it updates itself at night."]


def service_status():
    """--service status: (lines to print, whether it runs)."""
    service_ready(root=False)
    if not SERVICE_FILE.is_file():
        return ["The ClarityNet service is not installed. Add it with: sudo claritynet --service on"], False
    _, answer = run(["systemctl", "is-active", "claritynet"])
    running = answer.strip() == "active"
    found = SERVICE_PORT.search(SERVICE_FILE.read_text(encoding="utf-8"))
    port = int(found.group(1)) if found else DEFAULT_PORT
    lines = [f"ClarityNet service: {'running' if running else 'not running'}", f"Port: {port}", f"Data folder: {SERVICE_DATA}"]
    if running:
        return [*lines, f"Dashboard: {dashboard_address(port)}"], True
    return [*lines, "Start it with: sudo systemctl start claritynet", "See why it stopped: journalctl -u claritynet"], False


def wake(mac, broadcast):
    """Send a Wake-on-LAN "magic packet": six 0xFF bytes, then the hardware address 16 times."""
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for target in {broadcast, "255.255.255.255"} - {""}:
            for port in (9, 7):
                try:
                    sock.sendto(packet, (target, port))
                except OSError:
                    pass
