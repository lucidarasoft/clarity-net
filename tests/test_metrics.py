# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""metrics.py: the Prometheus text format, label escaping, and which devices get their own series."""

import re
import unittest
from unittest import mock

import support  # noqa: F401  (first: sandboxes every user folder)
from claritynet import metrics
from claritynet import scanner as scanner_mod
from claritynet.scanner import Scanner
from claritynet.store import Store

# One sample line of the text format: a name, labels with quoted (escaped) values, and a number.
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(?:[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\["\\n])*",?)*\})? (-?[0-9.]+(?:e[+-]?[0-9]+)?)$')
NAMES = {"claritynet_devices", "claritynet_device_up", "claritynet_device_answer_ms", "claritynet_internet_answer_ms",
         "claritynet_scan_seconds", "claritynet_last_scan_timestamp_seconds", "claritynet_scans_failed_total",
         "claritynet_alerts_sent_total", "claritynet_build_info"}


def device(key, **fields):
    """A device as Scanner.snapshot() shows it, with only the fields metrics reads."""
    return dict({"key": key, "name": "Unnamed device", "kind": "unknown", "label": "", "known": False, "watch": False,
                 "important": 0, "new": False, "away": False, "missing": False, "responding": True, "ms": 4.2}, **fields)


def snapshot(*devices, **fields):
    return dict({"devices": list(devices), "internet": {"ms": 12.5}, "finished": 1767225600.25, "version": "1.1.3",
                 "build": "261116-0231-run57.1"}, **fields)


COUNTERS = {"scan_seconds": 8.5, "scans_failed": 2, "alerts": {("telegram", "sent"): 3, ("ntfy", "failed"): 1, ("ntfy", "sent"): 5}}


def samples(text):
    """{(name, labels text): value} of every sample line."""
    found = {}
    for line in text.splitlines():
        if not line.startswith("#"):
            match = SAMPLE.match(line)
            found[match.group(1), match.group(2) or ""] = match.group(3)
    return found


class Format(unittest.TestCase):
    def test_every_line_is_valid_and_each_metric_is_announced_once(self):
        text = metrics.render(snapshot(device("aa:bb:cc:dd:ee:01", label="Printer", kind="printer")), COUNTERS)
        self.assertTrue(text.endswith("\n"))
        announced, typed = [], {}
        for line in text.splitlines():
            if line.startswith("# HELP "):
                announced.append(line.split()[2])
            elif line.startswith("# TYPE "):
                _, _, name, kind = line.split()
                typed[name] = kind
                self.assertEqual(name, announced[-1])                    # TYPE right after its HELP
            else:
                self.assertRegex(line, SAMPLE)
                self.assertEqual(SAMPLE.match(line).group(1), announced[-1], line)   # samples under their own name
        self.assertEqual(len(announced), len(set(announced)))
        self.assertEqual(set(announced), NAMES)
        self.assertEqual({n for n, k in typed.items() if k == "counter"}, {"claritynet_scans_failed_total", "claritynet_alerts_sent_total"})

    def test_values(self):
        found = samples(metrics.render(snapshot(
            device("aa:bb:cc:dd:ee:01", label="Printer", kind="printer", ms=3.0),
            device("aa:bb:cc:dd:ee:02", known=True, responding=False, ms=None),
            device("aa:bb:cc:dd:ee:03", watch=True, away=True, responding=False, ms=None),
            device("aa:bb:cc:dd:ee:04", new=True)), COUNTERS))
        self.assertEqual({k[1]: v for k, v in found.items() if k[0] == "claritynet_devices"},
                         {'{state="online"}': "2", '{state="quiet"}': "1", '{state="away"}': "1", '{state="new"}': "1"})
        up = {k[1]: v for k, v in found.items() if k[0] == "claritynet_device_up"}
        self.assertEqual(up, {'{key="aa:bb:cc:dd:ee:01",name="Unnamed device",kind="printer"}': "1",
                              '{key="aa:bb:cc:dd:ee:02",name="Unnamed device",kind="unknown"}': "1",
                              '{key="aa:bb:cc:dd:ee:03",name="Unnamed device",kind="unknown"}': "0"})
        answers = {k[1]: v for k, v in found.items() if k[0] == "claritynet_device_answer_ms"}
        self.assertEqual(answers, {'{key="aa:bb:cc:dd:ee:01",name="Unnamed device",kind="printer"}': "3"})   # no answer: no sample
        self.assertEqual(found["claritynet_internet_answer_ms", ""], "12.5")
        self.assertEqual(found["claritynet_scan_seconds", ""], "8.5")
        self.assertEqual(found["claritynet_last_scan_timestamp_seconds", ""], "1767225600.25")
        self.assertEqual(found["claritynet_scans_failed_total", ""], "2")
        self.assertEqual([(k[1], v) for k, v in found.items() if k[0] == "claritynet_alerts_sent_total"],
                         [('{channel="ntfy",result="failed"}', "1"), ('{channel="ntfy",result="sent"}', "5"), ('{channel="telegram",result="sent"}', "3")])
        self.assertEqual(found["claritynet_build_info", '{version="1.1.3",build="261116-0231-run57.1"}'], "1")

    def test_nothing_measured_yet(self):
        found = samples(metrics.render(snapshot(internet={"ms": None}, finished=None), {"scan_seconds": None, "scans_failed": 0, "alerts": {}}))
        self.assertEqual(found["claritynet_devices", '{state="online"}'], "0")
        for name in ("claritynet_internet_answer_ms", "claritynet_scan_seconds", "claritynet_last_scan_timestamp_seconds"):
            self.assertNotIn((name, ""), found)
        self.assertEqual(found["claritynet_scans_failed_total", ""], "0")

    def test_escaping(self):
        text = metrics.render(snapshot(device("k1", label='a"b\\c\nd', name='a"b\\c\nd')), COUNTERS)
        self.assertIn('claritynet_device_up{key="k1",name="a\\"b\\\\c\\nd",kind="unknown"} 1\n', text)
        self.assertEqual(metrics.escape('a"b\\c\nd'), 'a\\"b\\\\c\\nd')

    def test_only_set_up_devices_get_their_own_series(self):
        visitors = [device(f"02:00:00:00:00:{n:02x}", name=f"Galaxy-S{n}") for n in range(50)]   # named by DNS only
        mine = device("aa:bb:cc:dd:ee:05", important=15, name="Front door")
        text = metrics.render(snapshot(*visitors, mine), COUNTERS)
        self.assertNotIn("Galaxy", text)
        self.assertEqual(text.count("claritynet_device_up{"), 1)
        self.assertIn('claritynet_devices{state="online"} 51', text)    # still counted


class Counters(unittest.TestCase):
    def test_scan_time_and_failed_scans(self):
        sweep = Scanner(demo=True, store=Store(None))
        self.assertEqual(sweep.counters(), {"scan_seconds": None, "scans_failed": 0, "alerts": {}})
        with mock.patch.object(scanner_mod.time, "sleep"):
            sweep.run()
        took = sweep.counters()["scan_seconds"]
        self.assertGreaterEqual(took, 0)
        with mock.patch.object(Scanner, "_demo_scan", side_effect=RuntimeError("boom")):
            sweep.run()
            sweep.run()
        self.assertEqual(sweep.counters()["scans_failed"], 2)
        text = metrics.render(sweep.snapshot(), sweep.counters())
        self.assertIn("claritynet_scans_failed_total 2\n", text)
        self.assertIn('claritynet_device_up{key="', text)              # this computer and the router are known


if __name__ == "__main__":
    unittest.main()
