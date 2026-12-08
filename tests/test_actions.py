# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""actions.py: live check, desktop alerts, opening files, sign-in start on every OS, Wake-on-LAN."""

import plistlib
import re
import unittest
from unittest import mock

import support
from claritynet import actions
from claritynet.system import ScanError
from support import FakeThread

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
        with mock.patch.object(actions, "SYSTEM", os_name), mock.patch.object(actions, "launch_command", return_value=LAUNCH) as launch:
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

if __name__ == "__main__":
    unittest.main()
