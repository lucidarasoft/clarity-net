# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Things done to or for a device: live check, Wake-on-LAN, desktop alerts, open files, start at sign-in."""

import os
import plistlib
import re
import socket
import subprocess
import sys
import threading
from pathlib import Path

from .system import NO_WINDOW, SYSTEM, ScanError, knock, ping, run

DEFAULT_PORT = 8765                               # the dashboard's usual port (--port changes it)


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
