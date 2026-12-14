# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""tray.py: the tooltip, the menu choices, the icon file, and staying away on other systems. The icon itself is
never shown in tests (it would appear by the clock of whoever runs them)."""

import time
import unittest
from unittest import mock

import support  # noqa: F401  (sandbox and path first)
from claritynet import tray


class Tray(unittest.TestCase):
    def test_tooltip_says_since_when(self):
        started = time.mktime((2026, 12, 1, 9, 42, 0, 0, 0, -1))
        since = "Running since 1 " + time.strftime("%b", time.localtime(started)) + ", 09:42"
        self.assertEqual(tray.tip_text(started), "ClarityNet\n" + since)                        # before the first scan
        self.assertEqual(tray.tip_text(started, (12, 9, 2)), "ClarityNet · 12 devices, 9 online · 2 new\n" + since)
        self.assertEqual(tray.tip_text(started, (1, 1, 0)), "ClarityNet · 1 device, 1 online\n" + since)

    def test_counts_are_kept_until_the_icon_shows(self):
        icon = tray.Tray({}, 0)
        icon.show(5, 4, 1)                                   # no icon yet: kept for when it appears
        self.assertEqual(icon.status, (5, 4, 1))

    def test_menu_choices_run_their_action(self):
        done = []
        icon = tray.Tray({name: (lambda name=name: done.append(name)) for name in ("open", "scan", "quit")}, 0)
        for number in (1, 2, 3, 0, 9):                      # 0: the menu closed with no choice
            icon.choose(number)
        self.assertEqual(done, ["open", "scan", "quit"])

    def test_icon_files_are_windows_icons(self):
        for name in ("claritynet.ico", "claritynet-new.ico"):
            self.assertEqual(tray.icon_file(name).read_bytes()[:4], b"\x00\x00\x01\x00")

    def test_only_on_windows(self):
        icon = tray.Tray({}, 0)
        with mock.patch.object(tray, "SYSTEM", "Linux"):
            self.assertFalse(icon.start())
        self.assertIsNone(icon.thread)
        icon.stop()                                         # nothing showing: nothing to do



class Update(unittest.TestCase):
    def test_menu_offers_the_update_while_one_waits(self):
        done = []
        icon = tray.Tray({name: (lambda name=name: done.append(name)) for name in ("open", "scan", "update", "quit")}, 0)
        icon.show(5, 4, 0, "1.2.0")
        self.assertEqual([entry[0] for entry in icon.entries() if entry], ["Open ClarityNet", "Scan now", "Update to 1.2.0", "Quit ClarityNet"])
        icon.choose(3)
        icon.show(5, 4, 0)                                   # installed or gone: the menu is as before
        icon.choose(3)
        self.assertEqual(done, ["update", "quit"])

    def test_no_update_item_on_the_servers_icon(self):
        icon = tray.Tray({"open": None}, 0, tray.SERVER_MENU)
        icon.show(1, 1, 0, "1.2.0")
        self.assertNotIn("Update to 1.2.0", [entry[0] for entry in icon.entries() if entry])

    def test_tooltip_says_an_update_is_there(self):
        self.assertTrue(tray.tip_text(0, (3, 2, 0), "1.2.0").endswith("\nUpdate available: 1.2.0"))
        self.assertNotIn("Update", tray.tip_text(0, (3, 2, 0)))

if __name__ == "__main__":
    unittest.main()


class FakeIcon:
    """tray.Tray without Windows: what the Companion showed."""
    made = []

    def __init__(self, actions, started, menu):
        self.actions, self.started, self.menu, self.shown, self.stopped = actions, started, menu, [], False
        FakeIcon.made.append(self)

    def start(self):
        return True

    def show(self, *counts):
        self.shown.append(counts)

    def stop(self):
        self.stopped = True


class Companion(unittest.TestCase):
    """ClarityNet --tray: only the icon for the server at boot. It asks the server, never scans itself."""

    def setUp(self):
        FakeIcon.made = []
        self.answers, self.asked, self.notes, self.gone = [], [], [], False
        patcher = mock.patch.object(tray, "Tray", FakeIcon)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.companion = tray.Companion(self.ask, mock.Mock(), lambda: self.gone, lambda *note: self.notes.append(note))

    def ask(self, path, data, timeout=5):
        self.asked.append((path, data))
        return self.answers.pop(0) if path == "/api/tray" else {}

    def test_shows_the_servers_counts_and_follows_it(self):
        self.answers[:] = [{"counts": [12, 9, 2], "started": 100, "tray": True}, None,
                           {"counts": [12, 9, 0], "started": 200, "tray": True}]
        now = 0.0
        self.assertTrue(self.companion.step(now))
        first = FakeIcon.made[0]
        self.assertEqual((first.shown, first.started), ([(12, 9, 2)], 100))
        self.assertEqual([entry[0] for entry in first.menu if entry], ["Open ClarityNet", "Scan now", "Hide this icon", "Stop ClarityNet"])
        self.assertTrue(self.companion.step(now))                  # an update restarts the server: no icon meanwhile
        self.assertTrue(first.stopped)
        self.assertTrue(self.companion.step(now))                  # back, with its new "Running since"
        self.assertEqual(FakeIcon.made[1].started, 200)
        self.assertEqual(self.asked, [("/api/tray", {"after": None, "wait": tray.TRAY_WAIT})] * 3)   # no "rev": an older server

    def test_asks_again_at_once_while_the_server_holds_each_question(self):
        """The server answers when something changes or after TRAY_WAIT seconds, so the icon asks again at once; a
        server that does not answer is asked again only after ASK_EVERY seconds."""
        self.answers[:] = [{"counts": [3, 3, 0], "started": 1, "tray": True, "rev": 7}, None,
                           {"counts": [3, 3, 0], "started": 1, "tray": False, "rev": 8}]
        waits = []
        self.companion.done.wait = lambda seconds: waits.append(seconds) or False
        self.companion.run()
        self.assertEqual([data["after"] for _, data in self.asked], [None, 7, None])
        self.assertEqual(waits, [0, tray.ASK_EVERY])

    def test_ends_when_the_option_is_off_or_the_server_is_gone_for_good(self):
        self.answers[:] = [{"counts": None, "started": 1, "tray": False}]
        self.assertFalse(self.companion.step(0.0))
        self.answers[:] = [None, None]
        self.gone = True                                           # no sign-in entry, never seen yet: waits first
        self.assertTrue(tray.Companion(self.ask, None, lambda: True, None).step(time.monotonic()))
        self.assertFalse(tray.Companion(self.ask, None, lambda: True, None).step(time.monotonic() - tray.WAIT_FIRST - 1))

    def test_hide_this_icon_and_stop_clarity_net(self):
        self.companion.hide_icon()
        self.assertEqual(self.asked, [("/api/settings", {"tray": False})])     # also at the next sign-in
        self.assertIn("Settings > General", self.notes[0][1])                 # how to show it again
        self.assertTrue(self.companion.done.is_set())
        for sure, asked in ((False, []), (True, [("/api/quit", {})])):
            self.asked, self.companion.done = [], tray.threading.Event()
            with mock.patch.object(tray, "sure_to_stop", return_value=sure):
                self.companion.stop()
            self.assertEqual((self.asked, self.companion.done.is_set()), (asked, sure))

    def test_the_stop_confirm_says_what_happens(self):
        self.assertEqual(tray.STOP_TITLE, "Stop ClarityNet?")
        self.assertEqual(tray.STOP_TEXT, "Other devices cannot open ClarityNet until it starts again. It starts again when Windows restarts.")
