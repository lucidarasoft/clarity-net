# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""log.py: server mode's log lines, --quiet, and desktop messages."""

import contextlib
import io
import unittest

import support  # noqa: F401  (sandbox and path first)
from claritynet import log

LINE = r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d  (INFO|WARN|ERROR)  \S.*$"


class Lines(unittest.TestCase):
    def setUp(self):
        self.addCleanup(log.set_mode, False, False)

    def said(self, *calls, server=True, quiet=False):
        log.set_mode(server, quiet)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            for text, level in calls:
                log.say(text, level)
        return out.getvalue()

    def test_format(self):
        lines = self.said(("Scan done: 3 devices, 0 new", "INFO"), ("Update failed: no space", "WARN"),
                          ("Couldn't save", "ERROR")).splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertRegex(line, LINE)
        self.assertTrue(lines[0].endswith("  INFO  Scan done: 3 devices, 0 new"))

    def test_quiet_keeps_only_problems(self):
        out = self.said(("Scan done", "INFO"), ("Port moved", "WARN"), ("Scan failed", "ERROR"), quiet=True)
        self.assertEqual([line.split("  ")[1] for line in out.splitlines()], ["WARN", "ERROR"])

    def test_one_line_whatever_the_text(self):
        out = self.said(("Scan failed: a\n2026-01-01 00:00:00  INFO  fake\r\nend", "ERROR"))
        self.assertEqual(len(out.splitlines()), 1)
        self.assertRegex(out.strip(), LINE)

    def test_device_text_cannot_move_the_cursor_or_turn_the_line(self):
        out = self.said(("Scan done: 1 device, 1 new (\x1b[2J\x1b[31mTV\u202e\x07)", "INFO"))
        self.assertNotRegex(out, "[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
        self.assertIn("( [2J [31mTV )", out)
        self.assertEqual(log.plain("Office\tTV\r\n"), "Office TV ")

    def test_desktop_terminal_is_unchanged(self):
        self.assertEqual(self.said(("Update: now ClarityNet 1.2.0.", "INFO"), server=False), "\n  Update: now ClarityNet 1.2.0.\n")
        self.assertEqual(self.said(("x", "INFO"), server=False, quiet=True), "\n  x\n")   # --quiet is for server logs


if __name__ == "__main__":
    unittest.main()
