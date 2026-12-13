# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Things done to or for a device: live check, Wake-on-LAN, desktop alerts, open files, start at sign-in, and the
server at boot (--service): a systemd service on Linux, a scheduled task on Windows, a LaunchDaemon on macOS."""

import getpass
import os
import plistlib
import re
import shlex
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from xml.sax.saxutils import escape

from .log import say
from .system import NO_WINDOW, SYSTEM, ScanError, as_admin, as_root, knock, local_ip, ping, run
from .vendors import cache_dir

DEFAULT_PORT = 8765                               # the dashboard's usual port (--port changes it)
SERVICE_FILE = Path("/etc/systemd/system/claritynet.service")    # the Linux service (--service on)
SERVICE_DATA = "/var/lib/claritynet"              # its data folder: systemd's StateDirectory, kept for its user
SYSTEMD = Path("/run/systemd/system")             # there when systemd runs this computer (sd_booted)
SERVICE_PORT = re.compile(r'"--port" "(\d+)"')    # the port in the unit's ExecStart line
SERVICE_CACHE = "/var/cache/claritynet-update"   # the update helper's own folder (root's; the service only reads it)
UPDATE_REQUEST = SERVICE_DATA + "/updates/request"   # the service writes it to ask for an update (update.Updater)
UPDATE_UNITS = ("claritynet-update.service", "claritynet-update.path", "claritynet-update.timer")
TASK = "ClarityNet"                               # Windows: the scheduled task that starts the server at boot
DAEMON_LABEL = "com.lucidarasoft.claritynet.server"
DAEMON = Path("/Library/LaunchDaemons") / (DAEMON_LABEL + ".plist")   # macOS: the LaunchDaemon that does the same
TASK_PORT = re.compile(r"--port\s+(\d+)")         # the port in the task's arguments (schtasks /query /xml)
SERVER_OFF = "server-off"                         # Windows: in the data folder, server mode was turned off on its page
ADMIN = {"Windows": "This needs administrator rights. Run it again. Windows may ask for approval.",
         "Darwin": "Run this with sudo."}         # what --service needs on each system (Linux: sudo too)
APPROVAL_WAIT = 600                               # Windows: the approval prompt and the step after it may take this long (s)
CANCELLED = 1223                                  # ERROR_CANCELLED: the Windows approval prompt was answered No
SERVICE_EXIT = {                                  # --service on|off exit code -> what the person reads (0: done)
    1: "Something went wrong. See Troubleshooting in the server guide.",
    2: "Windows did not accept the task that starts the server. See Troubleshooting in the server guide.",
    3: "ClarityNet's folder name has a line break in it. Move ClarityNet to another folder, then try again.",
    4: "The server did not answer. Restart the computer, or see Troubleshooting in the server guide.",
}
SEE_MASK = 0x40 | 0x100 | 0x400                   # ShellExecuteEx: keep the process handle, finish before returning, no error box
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


def batch_start(cmd):
    """A Windows sign-in entry (a batch file) that starts `cmd` and ends; % starts a variable, so it is doubled."""
    return '@start "" ' + " ".join(f'"{part}"' for part in cmd).replace("%", "%%") + "\r\n"


def set_startup(on, port=DEFAULT_PORT):
    """Start ClarityNet quietly on `port` when you sign in, or stop doing that. Returns what was done. Windows and
    macOS: the server at boot (--service on) and this are never both on, so turning this on removes that (it needs
    administrator rights; without them ScanError says how, and nothing changes)."""
    entry = startup_file()
    if not on:
        entry.unlink(missing_ok=True)
        return f"Removed {entry}"
    before = ""
    if SYSTEM in ADMIN and boot_server() and not server_turned_off():
        if not as_admin():
            raise ScanError("ClarityNet is in server mode, so it starts with the computer. To start it at sign-in instead, "
                            "first turn server mode off with: claritynet --service off" + (" (Windows may ask for approval)." if SYSTEM == "Windows" else " with sudo."))
        set_service(False)
        before = "Turned off server mode (ClarityNet uses server mode or the start at sign-in, not both). "
    cmd = launch_command(port)
    if SYSTEM == "Windows":
        text = batch_start(cmd)
    elif SYSTEM == "Darwin":
        text = plistlib.dumps({"Label": "com.lucidarasoft.claritynet", "ProgramArguments": cmd, "RunAtLoad": True}).decode("utf-8")
    else:
        text = ("[Desktop Entry]\nType=Application\nName=ClarityNet\nComment=See every device on your local network\n"
                f"Exec={desktop_exec(cmd)}\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n")
    entry.parent.mkdir(parents=True, exist_ok=True)
    with entry.open("w", encoding="utf-8", newline="") as file:   # Path.write_text has no newline before 3.10
        file.write(text)
    return f"{before}Added {entry}"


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
    """Raise ScanError, with nothing changed, where the server at boot can't be set up: another system, Linux without
    systemd, or (`root`) without administrator rights (sudo; on Windows the approval prompt)."""
    if SYSTEM in ADMIN:
        if root and not as_admin():
            raise ScanError(ADMIN[SYSTEM])
        return
    if SYSTEM != "Linux":
        raise ScanError("--service works on Linux, Windows and macOS. On this computer use --startup on.")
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


def set_service(on, port=DEFAULT_PORT, user=None, stop=None):
    """--service on: run ClarityNet in server mode from every boot, before anyone signs in, and start it now; a second
    run (another port) updates it. --service off: stop it and remove it; the data is kept. Returns the lines to print.
    Linux: a hardened systemd service with its own user and update units. Windows: a scheduled task (set_task).
    macOS: a LaunchDaemon (set_daemon). Both run as the person who set it up, with their usual data folder.
    Windows and macOS: `stop()` stops the copy that runs here once the new server is ready to start (one copy at a
    time); `user`: the Windows account it runs as (--service-user), when another account gave the approval."""
    service_ready()
    if SYSTEM == "Windows":
        return set_task(on, port, user, stop)
    if SYSTEM == "Darwin":
        return set_daemon(on, port, stop)
    if not on:
        if not SERVICE_FILE.is_file():
            return ["The ClarityNet service is not installed."]
        run(["systemctl", "disable", "--now", "claritynet", *UPDATE_UNITS[1:]], timeout=90)    # already stopped: fine
        for name in ("claritynet.service", *UPDATE_UNITS):
            SERVICE_FILE.with_name(name).unlink(missing_ok=True)
        systemctl("daemon-reload")
        return ["Removed the ClarityNet service.", f"Your data is kept in {SERVICE_DATA}.",
                f"To delete it too: sudo rm -r {SERVICE_DATA} /var/lib/private/claritynet {SERVICE_CACHE}"]
    if not all(map(others_can_read, program_files())):
        raise ScanError("The service can't read ClarityNet's program files (they are in a private folder). Install it "
                        "for every user with: sudo pipx install --global claritynet (pipx 1.5 or newer), or put "
                        "claritynet.pyz in /opt/claritynet/, then run this again.")
    cmd = service_command(port)
    if has_control(cmd):
        raise ScanError("ClarityNet's folder name has a line break in it. Move it, for example to /opt/claritynet/.")
    units = {SERVICE_FILE.name: service_unit(cmd), **update_units(start_command(["--update", "--service-update"]))}
    for name, text in units.items():
        with SERVICE_FILE.with_name(name).open("w", encoding="utf-8", newline="") as file:
            file.write(text)
        os.chmod(SERVICE_FILE.with_name(name), 0o644)
    for step in (("daemon-reload",), ("enable", "claritynet"), ("enable", "--now", *UPDATE_UNITS[1:]), ("restart", "claritynet")):
        systemctl(*step)
    return ["ClarityNet runs as a service now. It starts each time the computer starts.", f"Dashboard: {dashboard_address(port)}",
            "See the setup code with: journalctl -u claritynet",
            "With Automatic updates on (Settings > About and updates), it updates itself at night."]


def service_status():
    """--service status: (lines to print, whether it runs)."""
    service_ready(root=False)
    if SYSTEM in ADMIN:
        return boot_status()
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


# ---- the server at boot on Windows (a scheduled task) and macOS (a LaunchDaemon) ----

def boot_command(data, port):
    """What the task or daemon runs: this copy in server mode, with the person's own data folder."""
    return start_command(["--server", "--data", str(data), *([] if port == DEFAULT_PORT else ["--port", str(port)])])


def windows_user():
    """DOMAIN\\name of the account this terminal runs as: the one the task runs as."""
    name, domain = os.environ.get("USERNAME") or getpass.getuser(), os.environ.get("USERDOMAIN", "")
    return f"{domain}\\{name}" if domain else name


def task_xml(cmd, user):
    """The Windows scheduled task: at every start-up (a minute later, so the network is up), as `user` whether or not
    anyone signs in, with no password stored (S4U: this computer and the network, no shared folders) and normal rights
    (not elevated). Never stopped for time, idle or battery; started again a minute after a crash."""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>ClarityNet server, made by claritynet --service on. Remove it with: claritynet --service off</Description>
    <URI>\\{TASK}</URI>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT1M</Delay></BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>S4U</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>10</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(cmd[0])}</Command><Arguments>{escape(subprocess.list2cmdline(cmd[1:]))}</Arguments></Exec>
  </Actions>
</Task>
"""


class ServiceFailed(ScanError):
    """--service could not finish: `code` is its exit code, and SERVICE_EXIT[code] what the person reads (the desktop
    app that asked for it reads only the code)."""

    def __init__(self, code):
        super().__init__(SERVICE_EXIT[code])
        self.code = code


def schtasks(*args, code=1):
    """Run schtasks; ServiceFailed(code) when it fails."""
    if run(["schtasks", *args], timeout=60)[0] != 0:
        raise ServiceFailed(code)


def has_control(cmd):
    return any(ord(char) < 32 for part in cmd for char in part)


def set_task(on, port, user=None, stop=None):
    """Windows --service on|off (as administrator): the scheduled task TASK (task_xml). On: the task is written first,
    then the copy that runs stops (`stop`), then the server starts; a refused task leaves everything as it was.
    `user`: the account the task runs as (--service-user: a standard user approved with an administrator's password,
    so this process has the administrator's name and folders). Then this process writes no file in that person's
    folders and leaves their sign-in start to them (cli.service_elevated, or the desktop app as it quits)."""
    if not on:
        if not boot_server():
            return ["Server mode is not on."]
        if stop:
            stop()                                # a server that runs saves its data first
        run(["schtasks", "/end", "/tn", TASK], timeout=60)       # not running: fine
        schtasks("/delete", "/tn", TASK, "/f")
        server_off_file().unlink(missing_ok=True)
        if user is None:
            set_tray(False)                       # the icon at sign-in was for that server
        return ["Server mode is off.", f"Your data is kept in {cache_dir()}."]
    own = user is None
    cmd, user = boot_command(cache_dir(), port), user or windows_user()
    if has_control(cmd) or has_control([user]):
        raise ServiceFailed(3)
    handle, name = tempfile.mkstemp(suffix=".xml")           # this process's own temporary folder
    try:
        with os.fdopen(handle, "w", encoding="utf-16", newline="\r\n") as file:   # schtasks reads UTF-16 with its BOM
            file.write(task_xml(cmd, user))
        run(["schtasks", "/end", "/tn", TASK], timeout=60)       # a second run: the old one stops (none: fine)
        schtasks("/create", "/tn", TASK, "/xml", name, "/f", code=2)
    finally:
        os.unlink(name)
    firewall = allow_firewall(cmd[0])
    server_off_file().unlink(missing_ok=True)     # turned off on its page before: on again now
    if stop:
        stop()
    schtasks("/run", "/tn", TASK, code=4)
    return [*(sign_in_start_off(startup_file()) if own else []), *task_on(user, port), *firewall]


def task_on(user, port):
    """What --service on says on Windows once the server at boot runs."""
    return ["ClarityNet runs in server mode now. It starts each time the computer starts, before anyone signs in.",
            f"It runs as {user} (no password stored), with your data in {cache_dir()}.", *after_on(port)]


def allow_firewall(program_path):
    """Windows, as administrator: let the installed app (ClarityNet.exe) in on private networks when no rule does yet,
    so phones can open the server (an install for one user may have skipped that step). A copy that runs from Python
    gets a line that says what to allow. Returns the lines to print."""
    hint = [f"Windows Firewall may block phones: allow {program_path} on private networks."]
    if program()[0] != "frozen":
        return hint
    if run(["netsh", "advfirewall", "firewall", "show", "rule", "name=ClarityNet"], timeout=30)[0] == 0:
        return []
    code, _ = run(["netsh", "advfirewall", "firewall", "add", "rule", "name=ClarityNet", "dir=in", "action=allow",
                   f"program={program_path}", "enable=yes", "profile=private"], timeout=30)
    return ["Windows Firewall: ClarityNet is allowed on private networks now."] if code == 0 else hint


def mac_user():
    """macOS under sudo: (name, home folder) of the person who typed sudo, whom the daemon runs as."""
    name = os.environ.get("SUDO_USER", "")
    if not name or name == "root":
        raise ScanError("Run this with sudo from your own account, so ClarityNet runs as you.")
    import pwd                                    # macOS and Linux only
    try:
        return name, Path(pwd.getpwnam(name).pw_dir)
    except KeyError:
        raise ScanError(f"There is no user {name} on this Mac.") from None


def daemon_plist(cmd, user, home):
    """The macOS LaunchDaemon: at every boot, as `user` (never root), with that user's home; started again after a
    crash (not after a clean stop: --quit, or an update that starts itself again)."""
    return plistlib.dumps({"Label": DAEMON_LABEL, "ProgramArguments": cmd, "UserName": user, "RunAtLoad": True,
                           "KeepAlive": {"SuccessfulExit": False}, "ThrottleInterval": 30, "WorkingDirectory": str(home),
                           "EnvironmentVariables": {"HOME": str(home)}}).decode("utf-8")


def set_daemon(on, port, stop=None):
    """macOS --service on|off (with sudo): the LaunchDaemon DAEMON (daemon_plist). On: the daemon is written, the copy
    that runs stops (`stop`), then the server starts; the person's sign-in start goes (one or the other)."""
    user, home = mac_user()
    data = home / "Library" / "Caches" / "claritynet"              # vendors.default_dir() of that user
    run(["launchctl", "bootout", f"system/{DAEMON_LABEL}"], timeout=60)   # stops a running one cleanly (SIGTERM); none: fine
    if not on:
        if not DAEMON.is_file():
            return ["Server mode is not on."]
        DAEMON.unlink()
        return ["Server mode is off.", f"Your data is kept in {data}."]
    with DAEMON.open("w", encoding="utf-8", newline="") as file:
        file.write(daemon_plist(boot_command(data, port), user, home))
    os.chmod(DAEMON, 0o644)
    if stop:
        stop()
    code, _ = run(["launchctl", "bootstrap", "system", str(DAEMON)], timeout=60)
    if code != 0:
        DAEMON.unlink()
        raise ScanError("macOS didn't start it (launchctl bootstrap). Nothing changed.")
    agent = home / "Library" / "LaunchAgents" / "com.lucidarasoft.claritynet.plist"    # startup_file() of that user
    return [*sign_in_start_off(agent), "ClarityNet runs in server mode now. It starts each time the computer starts, before anyone signs in.",
            f"It runs as {user}, with your data in {data}.", *after_on(port)]


def sign_in_start_off(entry):
    """The server at boot replaces the sign-in start: remove it, and say so (nothing when there was none)."""
    if not entry.exists():
        return []
    entry.unlink()
    return ["Turned off the start at sign-in, because server mode replaces it."]


def after_on(port):
    return [f"Dashboard: {dashboard_address(port)}",
            f"The first time, open http://127.0.0.1:{port} on this computer and create a password. "
            "No setup code is needed there."]


def server_off_file():
    return cache_dir() / SERVER_OFF


def server_turned_off():
    """Windows: server mode was turned off on the server's own page. That server has no administrator rights to remove
    the task, so it wrote SERVER_OFF in the data folder: the task still starts at boot, and the server stops at once
    (cli.main). --service on or off removes the file."""
    return SYSTEM == "Windows" and server_off_file().is_file()


def session_zero():
    """Windows: this process has no desktop (session 0), like the task at boot starts it."""
    import ctypes                                 # Windows only
    from ctypes import wintypes
    kernel32, session = ctypes.windll.kernel32, wintypes.DWORD()
    return bool(kernel32.ProcessIdToSessionId(kernel32.GetCurrentProcessId(), ctypes.byref(session))) and session.value == 0


def started_by():
    """How this server was started, so its page can say how to stop it: task (the Windows task at boot), daemon (the
    macOS LaunchDaemon), systemd (the Linux service), docker, home-assistant, or terminal (by hand)."""
    env = os.environ.get("CLARITYNET_INSTALL", "").strip().lower()       # set by the image, the add-on and the unit
    if env in ("docker", "home-assistant", "systemd"):
        return env
    if SYSTEM == "Windows" and session_zero() and boot_server():
        return "task"
    if SYSTEM == "Darwin" and os.getppid() == 1 and DAEMON.is_file():
        return "daemon"
    return "terminal"


def tray_command():
    """The notification area icon for the server at boot (Windows): ClarityNet --tray, with the server's data folder."""
    return start_command(["--tray", "--data", str(cache_dir())])


def set_tray(on):
    """Windows server mode: the sign-in entry starts only the notification area icon (tray.Companion), or is removed.
    It is the sign-in start's file: the server at boot and the start at sign-in are one or the other."""
    entry = startup_file()
    if not on:
        entry.unlink(missing_ok=True)
        return
    entry.parent.mkdir(parents=True, exist_ok=True)
    with entry.open("w", encoding="utf-8", newline="") as file:
        file.write(batch_start(tray_command()))


def start_tray():
    """Windows: show the notification area icon now, in this person's desktop (the server at boot has none)."""
    try:
        subprocess.Popen(tray_command(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=NO_WINDOW, close_fds=True)
    except OSError:                               # it shows at the next sign-in instead
        pass


def boot_server():
    """Windows or macOS: the server at boot is set up (--service on). Windows: also when it was turned off on its
    page (server_turned_off)."""
    if SYSTEM == "Windows":
        return run(["schtasks", "/query", "/tn", TASK], timeout=30)[0] == 0
    return SYSTEM == "Darwin" and DAEMON.is_file()


def boot_status():
    """Windows and macOS --service status: (lines to print, whether the dashboard answers)."""
    if SYSTEM == "Windows":
        code, text = run(["schtasks", "/query", "/tn", TASK, "/xml"], timeout=30)
        found = TASK_PORT.search(text)
        port = int(found.group(1)) if found else DEFAULT_PORT
        start = "Start it: restart the computer, or run claritynet --service on again."
        add = "Add it with: claritynet --service on (Windows may ask for approval)"
    else:
        try:
            args = plistlib.loads(DAEMON.read_bytes()).get("ProgramArguments") or []
            code = 0
        except (OSError, ValueError, AttributeError):    # not there (plistlib.InvalidFileException is a ValueError)
            args, code = [], 1
        port = next((int(value) for flag, value in zip(args, args[1:]) if flag == "--port" and str(value).isdigit()), DEFAULT_PORT)
        start = f"Start it: sudo launchctl kickstart system/{DAEMON_LABEL}"
        add = "Add it with: sudo claritynet --service on"
    if code != 0:
        return [f"Server mode is not on. {add}"], False
    if server_turned_off():
        return ["Server mode was turned off in Settings. Turn it on again with: "
                "claritynet --service on (Windows may ask for approval)"], False
    running = knock("127.0.0.1", port, timeout=1.0)[0] == "open"
    lines = [f"ClarityNet server mode: {'running' if running else 'not running'}", f"Port: {port}"]
    if running:
        return [*lines, f"Dashboard: {dashboard_address(port)}"], True
    return [*lines, start], False


# ---- turning the server at boot on or off from the desktop app (Settings > General > Server mode) ----

def elevate(cmd, deadline, approved=None):
    """Windows: run `cmd` with administrator rights, after the Windows approval prompt, and wait for it until `deadline`
    (time.monotonic()). ShellExecuteExW "runas" starts the program itself, hidden: no cmd.exe, so no shell reads the
    command. `approved()` is called once the prompt was answered Yes. Returns the exit code, CANCELLED when the prompt
    was answered No, 3 for a command with a control character, or None when it did not end by the deadline (the
    prompt may still be open)."""
    if has_control(cmd):
        return 3
    result = []
    worker = threading.Thread(target=lambda: result.append(run_as_admin(cmd, deadline, approved)), daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))   # the prompt has no time limit of its own
    return result[0] if result else None


def run_as_admin(cmd, deadline, approved):
    """elevate's work (Windows only): (exit code, CANCELLED, or None when it still runs at the deadline)."""
    import ctypes                                 # Windows only
    from ctypes import wintypes

    class Info(ctypes.Structure):                 # SHELLEXECUTEINFOW
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                    ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", wintypes.HKEY),
                    ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]
    shell32, kernel32 = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = (ctypes.POINTER(Info),)
    kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
    kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    info = Info(cbSize=ctypes.sizeof(Info), fMask=SEE_MASK, lpVerb="runas", lpFile=cmd[0],
                lpParameters=subprocess.list2cmdline(cmd[1:]), nShow=0)        # SW_HIDE
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        return CANCELLED if ctypes.get_last_error() == CANCELLED else 1
    if not info.hProcess:
        return 1
    try:
        if approved:
            approved()
        if kernel32.WaitForSingleObject(info.hProcess, int(max(0.0, deadline - time.monotonic()) * 1000)) != 0:
            return None
        code = wintypes.DWORD()
        return code.value if kernel32.GetExitCodeProcess(info.hProcess, ctypes.byref(code)) else 1
    finally:
        kernel32.CloseHandle(info.hProcess)


def switch_command(what, port):
    """The command this copy runs, with administrator rights, to turn the server at boot on or off for this person:
    their data folder and account (Windows: the approval may come from another account, whose folders differ)."""
    return start_command(["--service", what, "--port", str(port), "--data", str(cache_dir()), "--service-user", windows_user()])


def shown_command(args):
    """The command a person types in a terminal to run this copy with `args`, with full paths. Windows: the console
    Python (not pythonw), the installed app's `claritynet` when its installer put it on the PATH, and "& " before a
    quoted program (PowerShell). macOS and Linux: with sudo."""
    kind, path = program()
    if kind == "frozen":
        cmd = ["claritynet" if (path.parent / "bin" / "claritynet.cmd").is_file() else str(path)]
    else:
        python = Path(sys.executable)
        if python.name.lower() == "pythonw.exe" and python.with_name("python.exe").exists():
            python = python.with_name("python.exe")
        cmd = [str(python), *(["-m", "claritynet"] if kind == "package" else [str(path)])]
    if SYSTEM != "Windows":
        return "sudo " + shlex.join([*cmd, *args])
    text = subprocess.list2cmdline([*cmd, *args])
    return "& " + text if text.startswith('"') else text


class ServerSwitch:
    """Settings > General > Server mode: S.boot, the server at boot as the page shows it. The desktop app: whether it
    is set up, and on Windows turning it on or off with one click and the Windows approval prompt (elevate, in the
    background; the page follows it in S.boot). macOS and Linux: the command to copy. A server: how to stop it, by
    how it was started (`by`, started_by): the Windows task with Turn off on its page (turn_off_here) and the icon at
    sign-in (tray), the commands for the macOS daemon and the Linux service, else what the page says. Looked up at
    start and after a change, never for each poll (boot_server runs schtasks)."""

    def __init__(self, port, demo=False, server=False, by="terminal"):
        self.port, self.demo, self.server, self.by = port, demo, server, by
        self.lock = threading.Lock()
        self.doing = ""                           # "wait" (the approval prompt), "busy" (approved: it runs), "on" (done)
        self.turning, self.why, self.error = "on", "", ""   # why the last try failed: refused, timeout or code
        self.set_up = False
        self.look()

    def look(self):
        found = not self.demo and (boot_server() and not server_turned_off() or service_installed())
        with self.lock:
            self.set_up = found

    def can(self):
        """click (Windows: this page does it), command (copy it to a terminal) or no (not on this computer)."""
        if self.server or SYSTEM == "Darwin" or SYSTEM == "Linux" and SYSTEMD.is_dir():
            return "command"
        return "click" if SYSTEM == "Windows" else "no"

    def commands(self, on):
        """The lines a person runs for on or off. Linux, ClarityNet in a private folder: install it for every user
        first (the service can't read a home folder)."""
        port = [] if self.port == DEFAULT_PORT else ["--port", str(self.port)]
        if not on:
            return [shown_command(["--service", "off"])]
        if SYSTEM == "Linux" and not all(map(others_can_read, program_files())):
            return ["sudo pipx install --global claritynet", "sudo claritynet --service on" + "".join(" " + part for part in port)]
        return [shown_command(["--service", "on", *port])]

    def state(self):
        with self.lock:
            if self.server:
                return {"state": "server", "by": self.by, "port": self.port,
                        "command": self.commands(False) if self.by in ("daemon", "systemd")
                        else ["docker stop claritynet"] if self.by == "docker" else []}     # compose.yaml's container_name
            can = self.can()
            failed = not self.doing and self.why
            return {"state": self.doing or ("failed" if failed else "set" if self.set_up else "off"), "set": self.set_up,
                    "turning": self.turning, "why": self.why, "error": self.error, "can": can, "port": self.port,
                    "command": self.commands(not self.set_up) if can == "command" else [], "backup": SYSTEM == "Linux"}

    def turn_off_here(self):
        """Turn off on the page of a server the Windows task started: it no longer starts at boot (server_turned_off)
        and the icon at sign-in goes. Then the server stops (server.Handler.service)."""
        if self.by != "task":
            raise ScanError("Run the command shown on this page.")
        server_off_file().write_text(time.strftime("%Y-%m-%d %H:%M:%S") + "\n", encoding="utf-8")
        set_tray(False)

    def tray(self, on):
        """Settings > General > Show the ClarityNet icon in the notification area, on a server the task started."""
        if self.by == "task":
            set_tray(on)

    def busy(self):
        """The page turns server mode on: when this copy is asked to quit now, the new server asked for it."""
        with self.lock:
            return self.turning == "on" and self.doing in ("busy", "on")

    def start(self, on):
        """The page's Turn on or Turn off (Windows): the approval prompt, then --service in the background. ValueError
        while one runs; ScanError where the page can't do it (the command is shown instead)."""
        if self.demo:
            raise ScanError("Not in the demo.")
        if self.can() != "click":
            raise ScanError("Run the command shown on this page.")
        with self.lock:
            if self.doing in ("wait", "busy"):
                raise ValueError
            self.doing, self.turning, self.why, self.error = "wait", "on" if on else "off", "", ""
        threading.Thread(target=self.run, args=(switch_command(self.turning, self.port),), daemon=True).start()

    def approved(self):
        with self.lock:
            self.doing = "busy"

    def run(self, cmd):
        code = elevate(cmd, time.monotonic() + APPROVAL_WAIT, self.approved)
        self.look()
        if code == 0 and self.turning == "off":
            set_tray(False)                       # the icon at sign-in was for that server
        with self.lock:
            self.doing = "on" if code == 0 and self.turning == "on" else ""
            self.why = "" if code == 0 else "refused" if code == CANCELLED else "timeout" if code is None else "code"
            self.error = SERVICE_EXIT.get(code, SERVICE_EXIT[1]) if self.why == "code" else ""
            turning = self.turning
        if code not in (0, CANCELLED, None):
            say(f"Server mode was not turned {turning}: {self.error} (exit code {code})", "WARN")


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
