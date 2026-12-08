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
        self.assertEqual([entry[0] for entry in icon.entries() if entry], ["Open ClarityNet", "Scan now", "Update to 1.2.0", "Quit"])
        icon.choose(3)
        icon.show(5, 4, 0)                                   # installed or gone: the menu is as before
        icon.choose(3)
        self.assertEqual(done, ["update", "quit"])

    def test_tooltip_says_an_update_is_there(self):
        self.assertTrue(tray.tip_text(0, (3, 2, 0), "1.2.0").endswith("\nUpdate available: 1.2.0"))
        self.assertNotIn("Update", tray.tip_text(0, (3, 2, 0)))

if __name__ == "__main__":
    unittest.main()
