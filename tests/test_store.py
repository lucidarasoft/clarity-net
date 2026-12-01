# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""store.py: scans, events, presence, pruning, people's changes, clearing, and the file itself."""

import contextlib
import io
import json
import threading
import unittest
from unittest import mock

import support
from claritynet import store as store_mod
from claritynet.store import EVENTS, HISTORY, SESSION_GAP, Store, internet_target
from claritynet.system import ScanError
from support import DAY, NET, found

T = 1_000_000           # a fixed "now" for the tests
A, B, PHONE = "00:11:22:33:44:01", "00:11:22:33:44:02", "f6:1b:2c:9d:40:7e"


def whats(fresh):
    return [what for _, _, what in fresh]


class Scans(unittest.TestCase):
    def test_first_scan_finds_nothing_new_then_joined_left_back(self):
        store = Store(None)
        self.assertEqual(store.seen([found(A)], T, NET), [])
        self.assertEqual(whats(store.seen([found(A), found(B)], T + 60, NET)), ["joined"])
        self.assertTrue(store.devices[B]["new"])
        self.assertEqual(whats(store.seen([], T + 120, NET)), ["left", "left"])
        self.assertEqual(whats(store.seen([found(A)], T + 180, NET)), ["back"])

    def test_this_computer_and_router_are_known_and_never_come_back(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store.seen([found(A), found(B, **{"self": True}), found("00:04:0e:5a:1c:90", gateway=True)], T + 60, NET)
        self.assertTrue(store.devices[B]["known"] and store.devices["00:04:0e:5a:1c:90"]["known"])
        self.assertNotIn("new", store.devices[B])
        store.seen([found(A)], T + 120, NET)
        self.assertEqual(whats(store.seen([found(A), found(B, **{"self": True})], T + 180, NET)), [])

    def test_keyed_by_ip_without_hardware_address(self):
        store = Store(None)
        store.seen([found("", ip="192.168.1.77")], T, NET)
        self.assertIn("192.168.1.77", store.devices)

    def test_answer_history_is_capped_and_gaps_marked(self):
        store = Store(None)
        for i in range(HISTORY + 10):
            store.seen([found(A), found(B)], T + i * 60, NET)
        self.assertEqual(len(store.devices[A]["history"]), HISTORY)
        store.seen([found(A)], T + 3600, NET)
        self.assertIsNone(store.devices[B]["history"][-1][1])                 # B left: a gap

    def test_presence_sessions(self):
        store = Store(None)
        for minute in range(0, 30, 5):
            store.seen([found(A)], T + minute * 60, NET)
        self.assertEqual(store.devices[A]["sessions"], [[T, T + 25 * 60]])
        store.seen([found(A)], T + 25 * 60 + SESSION_GAP + 60, NET)            # after a gap: a new stay
        self.assertEqual(len(store.devices[A]["sessions"]), 2)
        store.seen([found(A)], T + 9 * DAY, NET)                               # 8 days of presence are kept
        self.assertEqual(store.devices[A]["sessions"], [[T + 9 * DAY, T + 9 * DAY]])

    def test_activity_log_is_capped(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        for i in range(1, EVENTS * 2):                                       # one "left" or "back" per scan
            store.seen([] if i % 2 else [found(A)], T + i * 60, NET)
        self.assertEqual(len(store.events), EVENTS)
        self.assertEqual(store.events[-1][0], T + (EVENTS * 2 - 1) * 60)       # the newest are kept

    def test_away_lists_this_network_within_keep_time(self):
        store = Store(None)
        store.seen([found(A), found(B)], T, NET)
        self.assertEqual([key for key, _ in store.away({A}, T + 60, NET)], [B])
        self.assertEqual(store.away({A}, T + 60, "10.0.0.0/24"), [])
        self.assertEqual(store.away({A}, T + 31 * DAY, NET), [])


class Pruning(unittest.TestCase):
    def scan_days(self, store, macs, days, start=T):
        """One scan a day, `days` days in a row, with these devices present."""
        for day in range(days):
            store.seen([found(mac) for mac in macs], start + day * DAY, NET)

    def test_short_visit_goes_a_day_after_leaving_named_stays(self):
        store = Store(None)
        store.seen([found(A), found(B)], T, NET)
        store.update(B, {"label": "Printer"})
        store.seen([], T + 60, NET)
        store.seen([], T + 2 * DAY, NET)
        self.assertEqual(list(store.devices), [B])

    def test_private_address_visitor_goes_even_after_a_long_stay(self):
        store = Store(None)
        for minute in range(0, 120, 10):
            store.seen([found(A), found(PHONE)], T + minute * 60, NET)
        store.seen([found(A)], T + 3 * 3600, NET)
        store.seen([found(A)], T + 2 * DAY, NET)
        self.assertNotIn(PHONE, store.devices)
        self.assertIn(A, store.devices)

    def test_regular_device_stays_until_keep_time(self):
        store = Store(None)
        self.scan_days(store, [A, PHONE], 3)                                   # seen on 3 days: a regular
        store.seen([], T + 5 * DAY, NET)
        self.assertIn(PHONE, store.devices)
        store.configure({"keep": 7})
        store.seen([], T + 12 * DAY, NET)
        self.assertNotIn(PHONE, store.devices)

    def test_this_computer_never_goes(self):
        store = Store(None)
        store.seen([found(A, **{"self": True})], T, NET)
        store.seen([], T + 60 * DAY, NET)
        self.assertIn(A, store.devices)


class Changes(unittest.TestCase):
    def test_update_cleans_values(self):
        store = Store(None)
        store.update("k", {"label": "  Kitchen   speaker ", "kind": "toaster", "link": "cable", "watch": 1})
        self.assertEqual(store.devices["k"], {"label": "Kitchen speaker", "link": "cable", "watch": True})
        store.update("k", {"label": "x" * 99, "note": " n " * 300, "group": "Living room"})
        self.assertEqual((len(store.devices["k"]["label"]), len(store.devices["k"]["note"])), (60, 500))
        store.update("k", {"label": "", "watch": False, "link": None, "group": "  "})
        self.assertEqual(store.devices["k"], {"note": store.devices["k"]["note"]})

    def test_names_devices_give_when_joining(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store._dirty = False
        self.assertTrue(store.heard(A, "Galaxy-A54", "Android 14"))                # found here by the last scan
        self.assertEqual((store.devices[A]["dhcp"], store.devices[A]["os"], store._dirty), ("Galaxy-A54", "Android 14", True))
        self.assertFalse(store.heard(PHONE, "Sams-Pixel", ""))   # not found by a scan yet: it waits
        self.assertNotIn(PHONE, store.devices)
        store.seen([found(A), found(PHONE)], T + 60, NET)
        self.assertEqual(store.devices[PHONE]["dhcp"], "Sams-Pixel")
        store.seen([found(A)], T + 120, NET)
        self.assertFalse(store.heard(PHONE, "Sams-Pixel", ""))   # it left: coming back is news
        self.assertNotIn("os", store.devices[PHONE])
        for n in range(70):                                            # strangers that never show up are not kept forever
            store.heard(f"02:00:00:00:00:{n:02x}", "x", "")
        self.assertEqual(len(store._introduced), 64)

    def test_opening_naming_or_marking_known_clears_new(self):
        for change in ({"seen": True}, {"label": "TV"}, {"known": True}, {"group": "Office"}):
            store = Store(None)
            store.devices["k"] = {"new": True}
            store.update("k", change)
            self.assertNotIn("new", store.devices["k"], change)
        store.update("k", {"known": False})
        self.assertNotIn("known", store.devices["k"])

    def test_configure_accepts_only_the_offered_choices(self):
        store = Store(None)
        for bad in ({"every": 7}, {"every": "60"}, {"every": True}, {"keep": 99}, {"keep": 7.0}):
            store.configure(bad)
        self.assertEqual(store.settings, {"every": 0, "notify": False, "keep": 30, "asked": False, "internet": ""})
        store.configure({"every": 300, "notify": 1, "keep": 7})
        self.assertEqual(store.settings, {"every": 300, "notify": True, "keep": 7, "asked": True,   # a choice answers the offer
                                          "internet": ""})

    def test_internet_target(self):
        for value, target in (("", ""), ("off", ""), (" Cloudflare ", "1.1.1.1"), ("google", "8.8.8.8"), ("9.9.9.9", "9.9.9.9")):
            self.assertEqual(internet_target(value), target, value)
        for bad in ("192.168.1.1", "127.0.0.1", "100.64.0.1", "224.0.0.1", "-n 5", "1.1.1", "example.com", 5, None):
            with self.assertRaises(ValueError, msg=bad):
                internet_target(bad)

    def test_internet_check_setting(self):
        store = Store(None)
        store.configure({"internet": "cloudflare"})
        self.assertEqual(store.settings["internet"], "1.1.1.1")
        with self.assertRaises(ValueError):
            store.configure({"every": 300, "internet": "10.0.0.1"})                # nothing changes then
        self.assertEqual((store.settings["every"], store.settings["internet"]), (0, "1.1.1.1"))
        store.configure({"internet": ""})
        self.assertEqual(store.settings["internet"], "")

    def test_keep_watching_is_asked_once(self):
        store = Store(None)
        store.configure({"asked": "yes"})                                   # only a real True counts
        self.assertFalse(store.settings["asked"])
        store.configure({"asked": True})
        store.configure({"every": 0})
        self.assertEqual((store.settings["every"], store.settings["asked"]), (0, True))

    def test_names_for_the_activity_log(self):
        store = Store(None)
        store.devices = {"a": {"label": "TV"}, "b": {"host": "nas.lan"}, "c": {"vendor": "Sonos"}, "d": {"ip": "192.168.1.4"}}
        self.assertEqual([store.name(k) for k in "abcd"], ["TV", "nas", "Sonos device", "Unnamed device (192.168.1.4)"])

    def test_recent_is_newest_first_with_names(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store.seen([found(A), found(B, host="tv.lan")], T + 60, NET)
        store.seen([found(A)], T + 120, NET)
        self.assertEqual([(e["what"], e["name"]) for e in store.recent()], [("left", "tv"), ("joined", "tv")])

    def test_get_is_a_copy(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store.get(A)["history"].append("changed")
        self.assertEqual(len(store.devices[A]["history"]), 1)


class Clearing(unittest.TestCase):
    def filled(self):
        store = Store(None)
        store.seen([found(A), found(B)], T, NET)
        store.seen([found(A), found(B), found(PHONE)], T + 60, NET)
        store.seen([found(A)], T + 120, NET)
        store.update(A, {"label": "NAS"})
        store.configure({"keep": 7})
        return store

    def test_each_kind_of_clear(self):
        store = self.filled()
        store.clear("history")
        self.assertFalse(any("history" in rec for rec in store.devices.values()))
        store.clear("sessions")
        self.assertFalse(any("sessions" in rec for rec in store.devices.values()))
        store.clear("events")
        self.assertEqual(store.events, [])
        store.clear("away")
        self.assertEqual(list(store.devices), [A])

    def test_one_device_and_everything(self):
        store = self.filled()
        store.clear("device", B)
        self.assertNotIn("history", store.devices[B])
        self.assertFalse(any(key == B for _, key, _ in store.events))
        self.assertEqual(store.devices[A]["label"], "NAS")
        store.clear("all")
        self.assertEqual((store.devices, store.events, store.settings["keep"]), ({}, [], 7))

    def test_bad_requests(self):
        store = self.filled()
        for what, key in (("nonsense", None), ("device", "no-such-device")):
            with self.assertRaises(ValueError):
                store.clear(what, key)

    def test_forget_and_facts(self):
        store = self.filled()
        facts = store.facts()
        self.assertEqual((facts["devices"], facts["path"], facts["bytes"]), (3, "", 0))
        self.assertGreater(facts["answers"], 0)
        store.forget(B)
        self.assertNotIn(B, store.devices)


class File(unittest.TestCase):
    def setUp(self):
        self.path = support.SANDBOX / f"store-{self.id()}.json"

    def test_save_and_load(self):
        store = Store(self.path)
        store.update("k", {"label": "NAS"})
        store.configure({"every": 300, "keep": 99, "theme": "dark"})
        again = Store(self.path).load()
        self.assertEqual(again.devices["k"]["label"], "NAS")
        self.assertEqual(again.settings, {"every": 300, "notify": False, "keep": 30, "asked": True, "internet": ""})
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["version"], 1)

    def test_load_turns_off_a_bad_internet_target(self):
        for value, target in (("8.8.8.8", "8.8.8.8"), ("--flood", ""), (["1.1.1.1"], "")):
            self.path.write_text(json.dumps({"settings": {"internet": value}}), encoding="utf-8")
            self.assertEqual(Store(self.path).load().settings["internet"], target, value)

    def test_load_survives_bad_files(self):
        for text in ("[1, 2", "[1, 2]", '{"devices": [1], "events": {"a": 1}, "settings": 5}', '{"events": [[1, "k"]]}'):
            self.path.write_text(text, encoding="utf-8")
            loaded = Store(self.path).load()
            self.assertEqual((loaded.devices, loaded.events), ({}, []), text)

    def test_scan_results_wait_people_changes_do_not(self):
        store = Store(self.path)
        store.seen([found(A)], T, NET)                                         # first write happens at once
        store.seen([found(A), found(B)], T + 60, NET)                          # then waits for SAVE_EVERY
        self.assertNotIn(B, self.path.read_text(encoding="utf-8"))
        store.flush()
        self.assertIn(B, self.path.read_text(encoding="utf-8"))
        store.update(A, {"label": "NAS"})
        self.assertIn("NAS", self.path.read_text(encoding="utf-8"))

    def test_first_scan_is_written_soon_after_the_computer_starts(self):
        with mock.patch.object(store_mod.time, "monotonic", return_value=5.0):   # the clock counts from boot
            Store(self.path).seen([found(A)], T, NET)
        self.assertIn(A, self.path.read_text(encoding="utf-8"))

    def test_save_problem_is_explained_and_flush_keeps_going(self):
        blocker = support.SANDBOX / f"file-{self.id()}"
        blocker.write_text("not a folder", encoding="utf-8")
        store = Store(blocker / "devices.json")
        with self.assertRaises(ScanError):
            store.save()
        store._dirty = True
        with contextlib.redirect_stdout(io.StringIO()) as out:
            store.flush()
        self.assertIn("Couldn't save", out.getvalue())

    def test_saves_from_many_threads_never_clash(self):
        store = Store(self.path)
        store.seen([found(A)], T, NET)
        problems = []

        def write():
            try:
                for _ in range(15):
                    store.save()
            except ScanError as problem:
                problems.append(problem)
        threads = [threading.Thread(target=write) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(problems, [])
        self.assertIn(A, json.loads(self.path.read_text(encoding="utf-8"))["devices"])

    def test_small_file_for_a_busy_week(self):
        store = Store(self.path)
        visitors = [f"f6:00:00:00:{i // 256:02x}:{i % 256:02x}" for i in range(400)]
        for hour in range(7 * 24):
            here = [found(A), found(B)] + [found(mac) for mac in visitors[hour * 2 % 400: hour * 2 % 400 + 6]]
            store.seen(here, T + hour * 3600, NET)
        store.flush()
        self.assertLess(self.path.stat().st_size, 400_000)
        self.assertLessEqual(len(store.events), store_mod.EVENTS)


if __name__ == "__main__":
    unittest.main()
