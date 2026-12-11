# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""actions.py: live check, desktop alerts, opening files, sign-in start on every OS, Wake-on-LAN, and the server at
boot (Linux service, Windows scheduled task, macOS LaunchDaemon) with every system call faked."""

import plistlib
import re
import stat
import subprocess
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import support
from claritynet import actions
from claritynet.system import ScanError
from support import FakeThread

OTHERS_CAN_READ = actions.others_can_read          # the real one (LinuxService fakes it)

LAUNCH = ["/usr/bin/python3", '/opt/My "Apps"/$HOME/50%/run.py', "--no-browser", "--port", "9000"]   # quotes, $, % and spaces
STRING_ESCAPES = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}


def parse_desktop_exec(value):
    """Read an Exec= value as the Desktop Entry spec says: string escapes first, then %% and the quoting."""
    value = re.sub(r"\\(.)", lambda m: STRING_ESCAPES.get(m.group(1), "\\" + m.group(1)), value).replace("%%", "%")
    return [re.sub(r"\\(.)", r"\1", arg) for arg in re.findall(r'"((?:[^"\\]|\\.)*)"', value)]


class Probe(unittest.TestCase):
    def test_ping_then_port_then_silence(self):
        with mock.patch.object(actions, "ping", return_value=(2.0, 64)):
            self.assertEqual(actions.probe("192.168.1.9"), [{"ms": 2.0, "how": "ping"}] * 3)
        knocked = []

        def knock(ip, port, timeout):
            knocked.append(port)
            return ("open", 5.0) if port == 80 else (None, None)
        with mock.patch.object(actions, "ping", return_value=None), mock.patch.object(actions, "knock", knock):
            self.assertEqual(actions.probe("192.168.1.9"), [{"ms": None, "how": ""}, {"ms": 5.0, "how": "port"}, {"ms": None, "how": ""}])
        self.assertEqual(knocked, [62078, 80, 443])                         # one port per try, never a burst
        with mock.patch.object(actions, "ping", return_value=None), mock.patch.object(actions, "knock", return_value=(None, None)):
            self.assertEqual(actions.probe("192.168.1.9", rounds=2), [{"ms": None, "how": ""}] * 2)


class Notify(unittest.TestCase):
    def sent(self, os_name):
        with mock.patch.object(actions, "SYSTEM", os_name), mock.patch.object(actions.threading, "Thread", FakeThread), \
                mock.patch.object(actions, "run") as run:
            actions.desktop_notify("New device", "Sam's \"phone\"; $(rm -rf ~)")
        return run.call_args

    def test_windows_text_travels_outside_the_script(self):
        call = self.sent("Windows")
        cmd, env = call.args[0], call.kwargs["env"]
        self.assertEqual(cmd[0], "powershell")
        self.assertNotIn("Sam's", " ".join(cmd))
        self.assertEqual((env["CLARITYNET_TITLE"], env["CLARITYNET_BODY"]), ("New device", "Sam's \"phone\"; $(rm -rf ~)"))

    def test_macos_and_linux_pass_text_as_arguments(self):
        self.assertEqual(self.sent("Darwin").args[0][-2:], ["New device", "Sam's \"phone\"; $(rm -rf ~)"])
        self.assertEqual(self.sent("Linux").args[0], ["notify-send", "New device", "Sam's \"phone\"; $(rm -rf ~)"])


class OpenOnComputer(unittest.TestCase):
    def opened(self, os_name, what):
        with mock.patch.object(actions, "SYSTEM", os_name), mock.patch.object(actions.subprocess, "Popen") as popen:
            actions.open_on_computer("192.168.1.50", what)
        return popen.call_args.args[0]

    def test_files_and_remote_desktop(self):
        self.assertEqual(self.opened("Windows", "files"), ["explorer", "\\\\192.168.1.50"])
        self.assertEqual(self.opened("Darwin", "files"), ["open", "smb://192.168.1.50"])
        self.assertEqual(self.opened("Linux", "files"), ["xdg-open", "smb://192.168.1.50"])
        self.assertEqual(self.opened("Windows", "rdp"), ["mstsc", "/v:192.168.1.50"])

    def test_refused(self):
        for os_name, what in (("Linux", "rdp"), ("Windows", "shell")):
            with self.assertRaises(ValueError):
                self.opened(os_name, what)
        with mock.patch.object(actions.subprocess, "Popen", side_effect=OSError), self.assertRaises(ScanError):
            actions.open_on_computer("192.168.1.50", "files")


class SignInStart(unittest.TestCase):
    def entry(self, os_name):
        """Turn sign-in start on for this OS (inside the test sandbox), and return the file's path and text."""
        with mock.patch.object(actions, "SYSTEM", os_name), mock.patch.object(actions, "launch_command", return_value=LAUNCH) as launch, \
                mock.patch.object(actions, "boot_server", return_value=False):
            path = actions.startup_file()
            self.assertEqual(actions.set_startup(True, 9000), f"Added {path}")
            launch.assert_called_once_with(9000)
            self.assertTrue(actions.startup_enabled())
            text = path.read_bytes().decode("utf-8")       # bytes: keep the \r\n of the Windows file
            self.assertEqual(actions.set_startup(False), f"Removed {path}")
            self.assertFalse(actions.startup_enabled())
        self.assertTrue(str(path).startswith(str(support.SANDBOX)))
        return path, text

    def test_windows_startup_folder(self):
        path, text = self.entry("Windows")
        self.assertEqual(path.name, "ClarityNet.cmd")
        self.assertEqual(text, '@start "" ' + " ".join(f'"{part}"' for part in LAUNCH).replace("%", "%%") + "\r\n")

    def test_macos_launch_agent(self):
        path, text = self.entry("Darwin")
        plist = plistlib.loads(text.encode("utf-8"))
        self.assertEqual(path.name, "com.lucidarasoft.claritynet.plist")
        self.assertEqual((plist["Label"], plist["ProgramArguments"], plist["RunAtLoad"]),
                         ("com.lucidarasoft.claritynet", LAUNCH, True))

    def test_linux_autostart_quotes_safely(self):
        path, text = self.entry("Linux")
        exec_line = next(line for line in text.splitlines() if line.startswith("Exec="))
        self.assertEqual(path.name, "claritynet.desktop")
        self.assertEqual(parse_desktop_exec(exec_line[len("Exec="):]), LAUNCH)
        self.assertIn("NoDisplay=true", text)

    def test_sign_in_start_replaces_the_server_at_boot(self):
        """#47: on Windows and macOS the two are never both on. Without administrator rights nothing changes."""
        for os_name in ("Windows", "Darwin"):
            with mock.patch.object(actions, "SYSTEM", os_name), mock.patch.object(actions, "launch_command", return_value=LAUNCH), \
                    mock.patch.object(actions, "boot_server", return_value=True), mock.patch.object(actions, "set_service") as service:
                with mock.patch.object(actions, "as_admin", return_value=False), self.assertRaisesRegex(ScanError, "--service off"):
                    actions.set_startup(True)
                self.assertFalse(actions.startup_enabled())
                service.assert_not_called()
                with mock.patch.object(actions, "as_admin", return_value=True):
                    said = actions.set_startup(True)
                service.assert_called_once_with(False)
                self.assertTrue(said.startswith("Removed the server at boot (it is one or the other). Added "), said)
                actions.set_startup(False)

    def test_turning_off_twice_is_fine(self):
        with mock.patch.object(actions, "SYSTEM", "Linux"):
            actions.set_startup(False)
            actions.set_startup(False)

    def test_launch_command(self):
        cmd = actions.launch_command()
        self.assertTrue(cmd[1].endswith("run.py"))                 # the tests run from a checkout
        self.assertEqual(cmd[2:], ["--no-browser"])
        self.assertEqual(actions.launch_command(9000)[-2:], ["--port", "9000"])
        app = str(support.SANDBOX / "ClarityNet" / "ClarityNet.exe")
        with mock.patch.object(actions.sys, "frozen", True, create=True), mock.patch.object(actions.sys, "executable", app):
            self.assertEqual(actions.launch_command(), [app, "--no-browser"])     # the installed Windows app


class Wake(unittest.TestCase):
    def sends(self, broadcast):
        sent = []

        class FakeSocket:
            def __init__(self, *args):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def setsockopt(self, *args):
                pass

            def sendto(self, data, target):
                sent.append((data, target))

        with mock.patch.object(actions.socket, "socket", FakeSocket):
            actions.wake("00:11:32:d4:90:6a", broadcast)
        return sent

    def test_magic_packet_to_both_broadcasts(self):
        sent = self.sends("192.168.1.255")
        self.assertEqual(sorted(target for _, target in sent),
                         [("192.168.1.255", 7), ("192.168.1.255", 9), ("255.255.255.255", 7), ("255.255.255.255", 9)])
        packet = sent[0][0]
        self.assertEqual(packet, b"\xff" * 6 + bytes.fromhex("001132d4906a") * 16)

    def test_without_a_known_network(self):
        self.assertEqual({target for _, target in self.sends("")}, {("255.255.255.255", 9), ("255.255.255.255", 7)})



class StartCommand(unittest.TestCase):
    def test_start_command_keeps_the_arguments(self):
        self.assertEqual(actions.start_command(["--port", "9000"])[-2:], ["--port", "9000"])
        self.assertEqual(actions.program()[0], "checkout")
        app = str(support.SANDBOX / "ClarityNet" / "ClarityNet.exe")
        with mock.patch.object(actions.sys, "frozen", True, create=True), mock.patch.object(actions.sys, "executable", app):
            self.assertEqual(actions.start_command(["--no-browser"]), [app, "--no-browser"])


def parse_exec_start(value):
    """Read an ExecStart= value as systemd does (systemd.syntax): quoted words, \\ escapes, %% and $$."""
    words = re.findall(r'"((?:[^"\\]|\\.)*)"', value)
    return [re.sub(r"\\(.)", r"\1", word).replace("%%", "%").replace("$$", "$") for word in words]


class LinuxService(unittest.TestCase):
    """#46: --service on|off|status writes a hardened systemd unit and runs systemctl (faked here: no real systemd)."""
    PROGRAM = ["/opt/claritynet/venv/bin/python", '/opt/My "Apps"/$HOME/50%/run.py']   # spaces, quotes, $ and %

    def setUp(self):
        folder = support.SANDBOX / f"service-{self.id()}"
        (folder / "run" / "systemd" / "system").mkdir(parents=True, exist_ok=True)
        self.unit, self.calls = folder / "claritynet.service", []
        self.answer, self.readable = (0, ""), True

        def fake_run(cmd, timeout=6, env=None):
            self.calls.append(cmd)
            return self.answer
        self.root = True
        for patcher in (mock.patch.object(actions, "SYSTEM", "Linux"), mock.patch.object(actions, "SERVICE_FILE", self.unit),
                        mock.patch.object(actions, "SYSTEMD", folder / "run" / "systemd" / "system"),
                        mock.patch.object(actions, "run", fake_run), mock.patch.object(actions, "as_root", lambda: self.root),
                        mock.patch.object(actions, "others_can_read", lambda path: self.readable),
                        mock.patch.object(actions, "local_ip", return_value="192.168.1.20"),
                        mock.patch.object(actions, "start_command", lambda args: [*self.PROGRAM, *args])):
            patcher.start()
            self.addCleanup(patcher.stop)

    def exec_start(self):
        line = next(line for line in self.unit.read_text(encoding="utf-8").splitlines() if line.startswith("ExecStart="))
        return parse_exec_start(line[len("ExecStart="):])

    def test_unit_text_runs_server_mode_hardened(self):
        text = actions.service_unit(actions.service_command())
        line = next(line for line in text.splitlines() if line.startswith("ExecStart="))
        self.assertEqual(parse_exec_start(line[len("ExecStart="):]), [*self.PROGRAM, "--server", "--data", "/var/lib/claritynet"])
        for setting in ("Environment=CLARITYNET_INSTALL=systemd", "DynamicUser=yes", "StateDirectory=claritynet",
                        "AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE",
                        "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes", "PrivateDevices=yes",
                        "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX", "Restart=on-failure", "WantedBy=multi-user.target",
                        "After=network-online.target"):
            self.assertIn(setting + "\n", text)
        self.assertNotIn("User=", text.replace("DynamicUser=", ""))          # never a fixed user, never root
        self.assertEqual(text.count("[Service]"), 1)
        custom = actions.service_unit(actions.service_command(9000))
        self.assertIn('"--server" "--data" "/var/lib/claritynet" "--port" "9000"', custom)

    def test_on_writes_the_unit_and_starts_it(self):
        lines = actions.set_service(True)
        self.assertEqual(self.exec_start(), [*self.PROGRAM, "--server", "--data", "/var/lib/claritynet"])
        self.assertEqual(self.calls, [["systemctl", "daemon-reload"], ["systemctl", "enable", "claritynet"],
                                      ["systemctl", "enable", "--now", "claritynet-update.path", "claritynet-update.timer"],
                                      ["systemctl", "restart", "claritynet"]])
        for name in actions.UPDATE_UNITS:                                    # #21: the update units come with it
            self.assertTrue(self.unit.with_name(name).is_file(), name)
        self.assertIn("Dashboard: http://192.168.1.20:8765", lines)
        self.assertIn("See the setup code with: journalctl -u claritynet", lines)

    def test_update_units(self):
        """#21: a root helper, started by the request file the service writes and by a nightly timer."""
        units = actions.update_units([*self.PROGRAM, "--update", "--service-update"])
        self.assertEqual(sorted(units), sorted(actions.UPDATE_UNITS))
        service, path, timer = (units[name] for name in actions.UPDATE_UNITS)
        line = next(line for line in service.splitlines() if line.startswith("ExecStart="))
        self.assertEqual(parse_exec_start(line[len("ExecStart="):]), [*self.PROGRAM, "--update", "--service-update"])
        for setting in ("Type=oneshot", "CacheDirectory=claritynet-update", "NoNewPrivileges=yes", "PrivateTmp=yes"):
            self.assertIn(setting + "\n", service)
        self.assertNotIn("DynamicUser", service)                             # root: it replaces the program files
        self.assertNotIn("[Install]", service)                               # started only by the path and the timer
        self.assertIn("PathChanged=/var/lib/claritynet/updates/request\n", path)
        self.assertIn("Unit=claritynet-update.service\n", path)
        self.assertIn("WantedBy=paths.target\n", path)
        for setting in ("OnCalendar=*-*-* 02:30", "RandomizedDelaySec=1h", "Unit=claritynet-update.service", "WantedBy=timers.target"):
            self.assertIn(setting + "\n", timer)
        for text in units.values():
            self.assertTrue(text.startswith("# Made by claritynet --service on."))
        on_disk = actions.set_service(True) and self.unit.with_name("claritynet-update.service").read_text(encoding="utf-8")
        self.assertIn('"--update" "--service-update"', on_disk)

    def test_on_twice_updates_the_port(self):
        actions.set_service(True)
        self.calls.clear()
        lines = actions.set_service(True, 9000)
        self.assertEqual(self.exec_start()[-2:], ["--port", "9000"])
        self.assertEqual(self.calls[-1], ["systemctl", "restart", "claritynet"])        # restart: the new port at once
        self.assertIn("Dashboard: http://192.168.1.20:9000", lines)

    def test_refusals_change_nothing(self):
        cases = (("root", False, "Run this with sudo."),
                 ("readable", False, "sudo pipx install --global claritynet"))
        for name, value, said in cases:
            setattr(self, name, value)
            with self.assertRaisesRegex(ScanError, re.escape(said)):
                actions.set_service(True)
            setattr(self, name, True)
        with mock.patch.object(actions, "SYSTEMD", support.SANDBOX / "no-systemd"), \
                self.assertRaisesRegex(ScanError, "This system doesn't use systemd. See the server guide for other ways."):
            actions.set_service(True)
        with mock.patch.object(actions, "SYSTEM", "FreeBSD"), self.assertRaisesRegex(ScanError, "Linux, Windows and macOS"):
            actions.set_service(True)
        self.assertFalse(self.unit.exists())
        self.assertEqual(self.calls, [])

    def test_a_failed_step_says_where_to_look(self):
        self.answer = (1, "")
        with self.assertRaisesRegex(ScanError, "systemctl daemon-reload didn't work. See why with: journalctl -u claritynet"):
            actions.set_service(True)

    def test_off_removes_the_unit_and_keeps_the_data(self):
        self.assertEqual(actions.set_service(False), ["The ClarityNet service is not installed."])
        actions.set_service(True)
        self.calls.clear()
        lines = actions.set_service(False)
        self.assertFalse(self.unit.exists())
        self.assertFalse(any(self.unit.with_name(name).exists() for name in actions.UPDATE_UNITS))
        self.assertEqual(self.calls, [["systemctl", "disable", "--now", "claritynet", "claritynet-update.path", "claritynet-update.timer"],
                                      ["systemctl", "daemon-reload"]])
        self.assertIn("Your data stays in /var/lib/claritynet.", lines)
        self.root = False
        with self.assertRaisesRegex(ScanError, "sudo"):
            actions.set_service(False)

    def test_status_in_both_states(self):
        self.root = False                                                     # status needs no sudo
        self.assertEqual(actions.service_status()[1], False)
        self.assertIn("sudo claritynet --service on", actions.service_status()[0][0])
        self.root = True
        actions.set_service(True, 9000)
        self.answer = (0, "active\n")
        lines, running = actions.service_status()
        self.assertTrue(running)
        self.assertEqual(lines, ["ClarityNet service: running", "Port: 9000", "Data folder: /var/lib/claritynet",
                                 "Dashboard: http://192.168.1.20:9000"])
        self.answer = (3, "inactive\n")
        lines, running = actions.service_status()
        self.assertFalse(running)
        self.assertEqual(lines[:3], ["ClarityNet service: not running", "Port: 9000", "Data folder: /var/lib/claritynet"])
        self.assertIn("journalctl -u claritynet", lines[-1])
        self.assertTrue(actions.service_installed())

    def test_others_can_read(self):
        modes = {}

        def fake_stat(path):
            return mock.Mock(st_mode=modes[Path(path).as_posix().split(":", 1)[-1]])
        top = Path("/opt/claritynet/claritynet.pyz")
        for folder in top.parents:
            modes[folder.as_posix().split(":", 1)[-1]] = stat.S_IFDIR | 0o755
        modes["/opt/claritynet/claritynet.pyz"] = stat.S_IFREG | 0o644
        with mock.patch.object(actions.os, "stat", fake_stat):
            self.assertTrue(OTHERS_CAN_READ(top))
            modes["/opt/claritynet/claritynet.pyz"] = stat.S_IFREG | 0o600              # only its owner may read it
            self.assertFalse(OTHERS_CAN_READ(top))
            modes["/opt/claritynet/claritynet.pyz"] = stat.S_IFREG | 0o644
            modes["/opt"] = stat.S_IFDIR | 0o750                                       # a home folder above it, closed to others
            self.assertFalse(OTHERS_CAN_READ(top))
            modes["/opt"] = stat.S_IFDIR | 0o755
            modes["/opt/claritynet"] = stat.S_IFDIR | 0o744                            # readable, but others can't open it
            self.assertFalse(OTHERS_CAN_READ(top))
            self.assertFalse(OTHERS_CAN_READ(Path("/opt/claritynet")))
        self.assertFalse(OTHERS_CAN_READ(support.SANDBOX / "no-such-file"))

class WindowsTask(unittest.TestCase):
    """#47: --service on Windows: a scheduled task at boot, as this user with no stored password (schtasks faked)."""
    PROGRAM = ["C:\\Users\\Ann Lee\\AppData\\Local\\Programs\\ClarityNet\\ClarityNet.exe"]

    def setUp(self):
        self.calls, self.xml, self.admin, self.task = [], "", True, False

        def fake_run(cmd, timeout=6, env=None):
            self.calls.append(cmd[:3])
            if cmd[1] == "/create":
                self.xml = Path(cmd[cmd.index("/xml") + 1]).read_text(encoding="utf-16")
                self.task = True
            elif cmd[1] == "/delete":
                self.task = False
            elif cmd[1] == "/query":
                return (0, self.xml) if self.task else (1, "")
            return 0, ""
        for patcher in (mock.patch.object(actions, "SYSTEM", "Windows"), mock.patch.object(actions, "run", fake_run),
                        mock.patch.object(actions, "as_admin", lambda: self.admin),
                        mock.patch.object(actions, "local_ip", return_value="192.168.1.20"),
                        mock.patch.object(actions, "knock", return_value=("open", 1.0)),
                        mock.patch.dict(actions.os.environ, {"USERNAME": "Ann Lee", "USERDOMAIN": "FAMILY-PC"}),
                        mock.patch.object(actions, "start_command", lambda args: [*self.PROGRAM, *args])):
            patcher.start()
            self.addCleanup(patcher.stop)

    def parts(self):
        root = ET.fromstring(self.xml)
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        return lambda path: root.find(path, ns).text

    def test_on_makes_the_task_starts_it_and_turns_sign_in_start_off(self):
        with mock.patch.object(actions, "launch_command", return_value=LAUNCH), mock.patch.object(actions, "boot_server", return_value=False):
            actions.set_startup(True)
        with mock.patch.object(actions, "program", return_value=("frozen", Path(self.PROGRAM[0]))):
            lines = actions.set_service(True, 9000)
        self.assertEqual([c[1] for c in self.calls], ["/end", "/create", "/run"])
        find = self.parts()
        self.assertEqual((find("t:Principals/t:Principal/t:UserId"), find("t:Principals/t:Principal/t:LogonType"),
                          find("t:Principals/t:Principal/t:RunLevel")), ("FAMILY-PC\\Ann Lee", "S4U", "LeastPrivilege"))
        self.assertEqual((find("t:Triggers/t:BootTrigger/t:Delay"), find("t:Settings/t:ExecutionTimeLimit"),
                          find("t:Settings/t:DisallowStartIfOnBatteries"), find("t:Settings/t:StopIfGoingOnBatteries")),
                         ("PT1M", "PT0S", "false", "false"))
        self.assertEqual(find("t:Actions/t:Exec/t:Command"), self.PROGRAM[0])
        self.assertEqual(find("t:Actions/t:Exec/t:Arguments"),
                         subprocess.list2cmdline(["--server", "--data", str(support.SANDBOX / "data"), "--port", "9000"]))
        self.assertNotIn("Password", self.xml)
        self.assertFalse(actions.startup_enabled())
        self.assertEqual(lines[0], "Turned off the start at sign-in: the server at boot replaces it.")
        self.assertIn("It runs as FAMILY-PC\\Ann Lee (no password stored), with your data in " + str(support.SANDBOX / "data") + ".", lines)
        self.assertIn("Dashboard: http://192.168.1.20:9000", lines)
        self.assertIn("First time? Set the password at http://127.0.0.1:9000 on this computer (no setup code needed here).", lines)
        self.assertFalse(any("Firewall" in line for line in lines))           # the installer's rule covers ClarityNet.exe
        status, running = actions.service_status()
        self.assertEqual((status, running), (["ClarityNet server at boot: running", "Port: 9000", "Dashboard: http://192.168.1.20:9000"], True))

    def test_python_copies_hear_about_the_firewall(self):
        lines = actions.set_service(True)
        self.assertIn(f"Windows Firewall may block phones: allow {self.PROGRAM[0]} on private networks.", lines)

    def test_status_off_and_stopped(self):
        self.assertEqual(actions.service_status(), (["ClarityNet doesn't run at boot. Add it with: claritynet --service on "
                                                     "(in a terminal opened as administrator)"], False))
        actions.set_service(True)
        with mock.patch.object(actions, "knock", return_value=(None, None)):
            lines, running = actions.service_status()
        self.assertFalse(running)
        self.assertEqual(lines[:2], ["ClarityNet server at boot: not running", "Port: 8765"])
        self.assertIn("schtasks /run /tn ClarityNet", lines[-1])

    def test_off_removes_it_and_keeps_the_data(self):
        self.assertEqual(actions.set_service(False), ["ClarityNet doesn't run at boot."])
        actions.set_service(True)
        self.calls.clear()
        self.assertEqual(actions.set_service(False)[0], "Removed the ClarityNet server at boot.")
        self.assertEqual([c[1] for c in self.calls], ["/query", "/end", "/delete"])
        self.assertFalse(self.task)

    def test_without_administrator_nothing_changes(self):
        self.admin = False
        for on in (True, False):
            with self.assertRaisesRegex(ScanError, "terminal opened as administrator"):
                actions.set_service(on)
        self.assertEqual(self.calls, [])
        self.assertEqual(actions.service_status()[1], False)                  # status needs no rights

    def test_a_refused_step_says_so(self):
        with mock.patch.object(actions, "run", return_value=(1, "")), self.assertRaisesRegex(ScanError, "Windows refused schtasks /create"):
            actions.set_service(True)


class MacDaemon(unittest.TestCase):
    """#47: --service on macOS: a LaunchDaemon that runs as the person who typed sudo (launchctl faked)."""

    def setUp(self):
        self.home = support.SANDBOX / f"mac-{self.id()}"
        (self.home / "Library" / "LaunchAgents").mkdir(parents=True, exist_ok=True)
        self.daemon, self.calls, self.root, self.answer = self.home / "daemon.plist", [], True, (0, "")

        def fake_run(cmd, timeout=6, env=None):
            self.calls.append(cmd)
            return self.answer if cmd[1] == "bootstrap" else (0, "")
        pwd = mock.Mock(getpwnam=lambda name: mock.Mock(pw_dir=str(self.home)))
        for patcher in (mock.patch.object(actions, "SYSTEM", "Darwin"), mock.patch.object(actions, "run", fake_run),
                        mock.patch.object(actions, "DAEMON", self.daemon), mock.patch.object(actions, "as_admin", lambda: self.root),
                        mock.patch.dict("sys.modules", {"pwd": pwd}), mock.patch.dict(actions.os.environ, {"SUDO_USER": "ann"}),
                        mock.patch.object(actions, "local_ip", return_value="192.168.1.20"),
                        mock.patch.object(actions, "knock", return_value=("open", 1.0)),
                        mock.patch.object(actions, "start_command", lambda args: ["/usr/local/bin/python3", "/Users/ann/claritynet.pyz", *args])):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_on_writes_the_daemon_as_the_user_and_starts_it(self):
        agent = self.home / "Library" / "LaunchAgents" / "com.lucidarasoft.claritynet.plist"
        agent.write_text("sign-in start", encoding="utf-8")
        lines = actions.set_service(True, 9000)
        plist = plistlib.loads(self.daemon.read_bytes())
        data = str(self.home / "Library" / "Caches" / "claritynet")
        self.assertEqual(plist["ProgramArguments"], ["/usr/local/bin/python3", "/Users/ann/claritynet.pyz", "--server", "--data", data, "--port", "9000"])
        self.assertEqual((plist["Label"], plist["UserName"], plist["RunAtLoad"], plist["KeepAlive"], plist["EnvironmentVariables"]),
                         ("com.lucidarasoft.claritynet.server", "ann", True, {"SuccessfulExit": False}, {"HOME": str(self.home)}))
        self.assertEqual(self.calls, [["launchctl", "bootout", "system/com.lucidarasoft.claritynet.server"],
                                      ["launchctl", "bootstrap", "system", str(self.daemon)]])
        self.assertFalse(agent.exists())
        self.assertEqual(lines[0], "Turned off the start at sign-in: the server at boot replaces it.")
        self.assertIn(f"It runs as ann, with your data in {data}.", lines)
        self.assertEqual(actions.service_status(), (["ClarityNet server at boot: running", "Port: 9000", "Dashboard: http://192.168.1.20:9000"], True))

    def test_off_and_refusals(self):
        self.assertEqual(actions.set_service(False), ["ClarityNet doesn't run at boot."])
        actions.set_service(True)
        self.assertEqual(actions.set_service(False)[0], "Removed the ClarityNet server at boot.")
        self.assertFalse(self.daemon.exists())
        self.assertEqual(actions.service_status()[1], False)
        self.answer = (5, "")
        with self.assertRaisesRegex(ScanError, "macOS didn't start it"):
            actions.set_service(True)
        self.assertFalse(self.daemon.exists())
        self.calls.clear()
        with mock.patch.dict(actions.os.environ, {"SUDO_USER": "root"}), self.assertRaisesRegex(ScanError, "from your own account"):
            actions.set_service(True)
        self.root = False
        with self.assertRaisesRegex(ScanError, "Run this with sudo."):
            actions.set_service(True)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
