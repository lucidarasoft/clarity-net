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
from claritynet import alerts, store as store_mod
from claritynet.devices import away_device, describe
from claritynet.store import EVENTS, HISTORY, Store, internet_target, uptime
from claritynet.system import ScanError
from support import DAY, NET, found

UPDATES = {"updates": True, **store_mod.UPDATE_FIELDS, "channels": [], "alert_link": "", "rules": {},   # what the updater and alerts keep,
           "quiet": dict(alerts.QUIET), "summary": dict(alerts.SUMMARY), "metrics": False, "mqtt": dict(store_mod.MQTT), "tray": True}   # untouched here

T = 1_000_000           # a fixed "now" for the tests
GONE = 600              # how long a device may be missing by default (10 minutes, no background scan)
A, B, PHONE = "00:11:22:33:44:01", "00:11:22:33:44:02", "f6:1b:2c:9d:40:7e"


def whats(fresh):
    return [what for _, _, what in fresh]


class Scans(unittest.TestCase):
    def test_first_scan_finds_nothing_new_then_joined_left_back(self):
        store = Store(None)
        self.assertEqual(store.seen([found(A)], T, NET), [])
        self.assertEqual(whats(store.seen([found(A), found(B)], T + 60, NET)), ["joined"])
        self.assertTrue(store.devices[B]["new"])
        self.assertEqual(whats(store.seen([], T + 120, NET)), [])                 # missing from one scan: not gone yet
        self.assertEqual(whats(store.seen([], T + 60 + GONE, NET)), ["left", "left"])
        self.assertEqual(whats(store.seen([found(A)], T + 120 + GONE, NET)), ["back"])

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
        store.seen([found(A)], T + 25 * 60 + store.grace() + 60, NET)          # after a gap: a new stay
        self.assertEqual(len(store.devices[A]["sessions"]), 2)
        store.seen([found(A)], T + 9 * DAY, NET)                               # kept for the keep time (30 days)
        self.assertEqual(len(store.devices[A]["sessions"]), 3)
        store.settings["keep"] = 1                                           # but at least 8 days
        store.seen([found(A)], T + 18 * DAY, NET)
        self.assertEqual(store.devices[A]["sessions"], [[T + 18 * DAY, T + 18 * DAY]])

    def test_activity_log_is_capped(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        step = 2 * GONE + 1                                                  # far apart: one missed scan is enough
        for i in range(1, EVENTS * 2 + 1):                                   # one "left" or "back" per scan
            store.seen([] if i % 2 else [found(A)], T + i * step, NET)
        self.assertEqual(len(store.events), EVENTS)
        self.assertEqual(store.events[-1][0], T + EVENTS * 2 * step)           # the newest are kept

    def test_networks_with_the_same_range_stay_apart(self):
        store = Store(None)
        home, cafe = "28:77:77:5d:30:ac", "b4:0f:3b:03:a5:a0"
        store.seen([found(home, "192.168.1.1", gateway=True, host="gpon.net"), found(A)], T, home, NET)
        store.seen([found(home, "192.168.1.1", gateway=True, host="gpon.net"), found(A), found(B)], T + 60, home, NET)
        self.assertTrue(store.devices[B]["new"])
        fresh = store.seen([found(cafe, "192.168.1.1", gateway=True, host="HG7.bbrouter"), found(PHONE)], T + 3600, cafe, NET)
        self.assertEqual(fresh, [])                                            # a new network starts quiet
        self.assertEqual(set(store.devices), {cafe, PHONE})
        self.assertNotIn("new", store.devices[PHONE])
        self.assertEqual([key for key, _ in store.away({PHONE}, T + 3660)], [cafe])   # home devices are not "away" here
        rows = {row["id"]: row for row in store.networks_list()}
        self.assertEqual((rows[home]["name"], rows[cafe]["name"]), ("gpon", "HG7"))
        self.assertEqual((rows[home]["alerts"], rows[home]["asked"], rows[cafe]["alerts"], rows[cafe]["asked"]),
                         (True, True, False, False))                       # the first network alerts; a later one asks
        self.assertEqual([row["id"] for row in store.networks_list()], [cafe, home])   # the connected one first
        self.assertEqual({key for key, _ in store.devices_of(home)}, {home, A, B})
        store.seen([found(home, "192.168.1.1", gateway=True), found(A), found(B)], T + 7200, home, NET)
        self.assertEqual(store.networks[home]["watched"], [[T, T + 60], [T + 7200, T + 7200]])   # away from home: a gap

    def test_a_router_stays_a_router_when_away(self):
        store = Store(None)
        router = "28:77:77:5d:30:ac"
        store.seen([found(router, "192.168.1.1", gateway=True)], T, NET)
        store.seen([], T + 60, NET)
        rec = store.get(router)
        shown = describe(away_device(rec), rec)
        self.assertEqual((shown["kind"], shown["name"], shown["known"]), ("router", "Router", True))

    def test_a_network_known_by_range_takes_its_router_id(self):
        store = Store(None)
        store.seen([found(A)], T, NET)                                         # the router's address not known yet
        store.update(A, {"label": "TV"})
        store.seen([found(A)], T + 60, "28:77:77:5d:30:ac", NET)
        self.assertEqual(list(store.networks), ["28:77:77:5d:30:ac"])
        self.assertEqual(store.devices[A]["label"], "TV")

    def test_people_name_choose_alerts_and_forget_networks(self):
        store = Store(None)
        store.seen([found(A)], T, "net-a", NET)
        store.seen([found(B)], T + 60, "net-b", NET)
        store.set_networks(["net-a"], {"name": "  Home  ", "alerts": False})
        self.assertEqual((store.networks["net-a"]["name"], store.networks["net-a"]["alerts"]), ("Home", False))
        store.set_networks(["net-b"], {"alerts": True})
        self.assertTrue(store.alerts_on() and store.networks["net-b"]["asked"])
        for bad in ((["net-b"], {"forget": True}), (["nowhere"], {"name": "x"}), ([], {"alerts": True})):   # never the connected one
            with self.assertRaises(ValueError):
                store.set_networks(*bad)
        store.set_networks(["net-b"], {"alerts": False})
        self.assertFalse(store.alerts_on())                                  # two networks: each one's own choice
        store.set_networks(["net-a"], {"forget": True})
        self.assertEqual(list(store.networks), ["net-b"])
        self.assertTrue(store.alerts_on())                                   # one network: the global switch decides

    def test_many_networks_change_at_once_or_not_at_all(self):
        store = Store(None)
        for n, net in enumerate(("a", "b", "c", "here")):
            store.seen([found(A)], T + n * 60, net, NET)
        store.set_networks(["a", "b", "c"], {"alerts": True})
        self.assertEqual([store.networks[net]["alerts"] for net in "abc"], [True, True, True])
        for bad in ((["a", "nowhere"], {"alerts": False}), (["b", "here"], {"forget": True}), (["a", "b"], {"name": "Same"})):
            with self.assertRaises(ValueError):
                store.set_networks(*bad)
        self.assertEqual([store.networks[net]["alerts"] for net in "abc"], [True, True, True])   # a bad list changed nothing
        self.assertEqual(store.networks["a"]["name"], "Network 1")
        store.set_networks(["a", "b", "a"], {"forget": True})               # an id sent twice counts once
        self.assertEqual(set(store.networks), {"c", "here"})

    def test_port_checks_per_network_and_when_a_device_is_due(self):
        store = Store(None)
        store.seen([found(A), found(B)], T, "home", NET)
        store.seen([found(A)], T + 60, "cafe", NET)
        self.assertEqual((store.port_checks("home"), store.port_checks("cafe"), store.port_checks("nowhere")), (True, False, False))
        self.assertEqual({row["id"]: row["ports"] for row in store.networks_list()}, {"home": True, "cafe": False})
        store.set_networks(["cafe"], {"ports": True})
        self.assertTrue(store.port_checks("cafe"))
        self.assertEqual(store.due([A], T + 60), [A])                         # never checked
        self.assertEqual(store.checked("cafe", A, [443, 80], [80, 443, 22], T + 60), [80, 443])
        self.assertEqual((store.get(A)["ports"], store.get(A)["ports_at"]), ([80, 443], T + 60))
        self.assertEqual(store.due([A], T + 3600), [])                        # checked an hour ago
        self.assertEqual(store.due([A], T + 60 + 86400), [A])                 # a day later: again
        self.assertNotIn("ports", store.networks["home"]["devices"][A])       # each network keeps its own
        self.assertEqual(store.checked("nowhere", A, [80], [80], T), [80])    # a network forgotten meanwhile: nothing breaks

    def test_a_check_changes_only_the_ports_it_knocked(self):
        store = Store(None)
        store.seen([found(A)], T, "home", NET)
        store.checked("home", A, [80, 8123], [22, 80, 443, 8123], T)          # "Check more ports" found 8123
        self.assertEqual(store.checked("home", A, [443], [22, 80, 443], T + 86400), [443, 8123])   # the daily check keeps it
        self.assertEqual(store.get(A)["ports_at"], T + 86400)
        self.assertEqual(store.checked("home", A, [], [22, 80, 443, 8123], T + 90000), [])

    def test_new_networks_ask_alert_or_stay_quiet(self):
        store = Store(None)
        store.configure({"new_net": "loud"})                                 # not a choice: ignored
        self.assertEqual(store.settings["new_net"], "ask")
        store.seen([found(A)], T, "first", NET)
        expected = {"ask": (False, False), "on": (True, True), "off": (False, True)}
        for n, choice in enumerate(("ask", "on", "off")):
            store.configure({"new_net": choice})
            store.seen([found(A)], T + 60 * (n + 1), choice, NET)
            self.assertEqual((store.networks[choice]["alerts"], store.networks[choice]["asked"]), expected[choice], choice)
        self.assertEqual((store.networks["first"]["alerts"], store.networks["first"]["asked"]), (True, True))   # the first one always alerts

    def test_away_lists_this_network_within_keep_time(self):
        store = Store(None)
        store.seen([found(A), found(B)], T, NET)
        self.assertEqual([key for key, _ in store.away({A}, T + 60)], [B])
        self.assertEqual(store.away({A}, T + 31 * DAY), [])
        store.seen([found(A)], T + 120, "10.0.0.0/24")                         # another network: its own list
        self.assertEqual(store.away({A}, T + 180), [])


class SleepingPhones(unittest.TestCase):
    """A device missing from a scan is not gone at once: phones sleep and skip scans."""

    def store(self, every=300, gone=10):
        store = Store(None)
        store.configure({"every": every, "gone": gone})
        return store

    def test_grace_is_the_setting_but_at_least_two_scans(self):
        for every, gone, grace in ((0, 10, 600), (60, 10, 600), (300, 5, 600), (900, 10, 1800), (900, 30, 1800), (300, 20, 1200)):
            self.assertEqual(self.store(every, gone).grace(), grace, (every, gone))

    def test_one_missed_scan_is_not_gone(self):
        store = self.store()
        store.seen([found(A), found(PHONE, watch=True)], T, NET)
        self.assertEqual(store.seen([found(A)], T + 300, NET), [])
        rec = store.get(PHONE)
        self.assertEqual((rec["present"], rec["missed"], rec["last_seen"]), (True, 1, T))
        self.assertEqual([key for key, _ in store.away({A}, T + 300)], [PHONE])     # listed by the scanner as missing
        self.assertIsNone(rec["history"][-1][1])                                     # a gap in the answer times

    def test_gone_after_grace_and_two_scans_at_the_time_last_seen(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        store.seen([found(A)], T + 300, NET)
        self.assertEqual(store.seen([found(A)], T + 600, NET), [[T, PHONE, "left"]])
        self.assertEqual((store.get(PHONE)["present"], "missed" in store.get(PHONE)), (False, False))
        self.assertEqual(store.seen([found(A)], T + 900, NET), [])                    # once
        self.assertEqual(whats(store.seen([found(A), found(PHONE)], T + 1200, NET)), ["back"])
        self.assertEqual(store.get(PHONE)["sessions"], [[T, T], [T + 1200, T + 1200]])

    def test_back_within_grace_is_one_unbroken_stay(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        store.seen([found(A)], T + 300, NET)
        self.assertEqual(store.seen([found(A), found(PHONE)], T + 600, NET), [])
        self.assertEqual(store.get(PHONE)["sessions"], [[T, T + 600]])
        self.assertNotIn("missed", store.get(PHONE))

    def test_fifteen_minute_scans_wait_thirty_minutes(self):
        store = self.store(every=900)
        store.seen([found(A), found(PHONE)], T, NET)
        self.assertEqual(store.seen([found(A)], T + 915, NET), [])
        self.assertEqual(store.seen([found(A), found(PHONE)], T + 1830, NET), [])    # back after two late scans: still one stay
        self.assertEqual(store.get(PHONE)["sessions"], [[T, T + 1830]])
        self.assertEqual(store.seen([found(A)], T + 2745, NET), [])                   # 15 min: not yet
        self.assertEqual(store.seen([found(A)], T + 3660, NET), [[T + 1830, PHONE, "left"]])   # 30 min and 2 scans

    def test_after_a_long_time_without_scans_one_missed_scan_is_enough(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        self.assertEqual(store.seen([found(A)], T + 3 * 3600, NET), [[T, PHONE, "left"]])   # the laptop slept

    def test_missing_then_back_after_a_long_time_left_meanwhile(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        store.seen([found(A)], T + 300, NET)
        fresh = store.seen([found(A), found(PHONE)], T + 3 * 3600, NET)
        self.assertEqual(fresh, [[T, PHONE, "left"], [T + 3 * 3600, PHONE, "back"]])
        self.assertEqual(store.get(PHONE)["sessions"], [[T, T], [T + 3 * 3600, T + 3 * 3600]])

    def test_left_is_kept_in_time_order(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        store.seen([found(A)], T + 300, NET)
        store.seen([found(A), found(B)], T + 600, NET)                              # B joins as the phone leaves
        self.assertEqual([(at, what) for at, _, what in store.events], [(T, "left"), (T + 600, "joined")])

    def test_a_day_of_a_phone_that_skips_every_third_scan(self):
        """Presence and events agree: one stay while it sleeps, and a real trip out from 12:00 to 14:00 shows
        as "left" at the last scan that saw it and "back" at the first scan after."""
        store, scan = self.store(), 300
        store.seen([found(A), found(PHONE)], T, NET)
        times = [T + n * scan for n in range(1, 24 * 12)]
        for n, now in enumerate(times, 1):
            out = T + 12 * 3600 <= now < T + 14 * 3600
            store.seen([found(A)] if out or n % 3 == 0 else [found(A), found(PHONE)], now, NET)
        seen_at = [T] + [now for n, now in enumerate(times, 1) if not (T + 12 * 3600 <= now < T + 14 * 3600) and n % 3]
        before = max(at for at in seen_at if at < T + 12 * 3600)
        after = min(at for at in seen_at if at >= T + 14 * 3600)
        self.assertEqual([(at, what) for at, key, what in store.events if key == PHONE], [(before, "left"), (after, "back")])
        self.assertEqual(store.get(PHONE)["sessions"], [[T, before], [after, seen_at[-1]]])

    def test_old_and_hand_edited_files(self):
        path = support.SANDBOX / f"store-{self.id()}.json"
        for value, gone in ((20, 20), (7, 10), ("30", 10), (10.0, 10)):
            path.write_text(json.dumps({"settings": {"gone": value}}), encoding="utf-8")
            self.assertEqual(Store(path).load().settings["gone"], gone, value)

    def test_devices_in_grace_are_not_dropped(self):
        store = self.store()
        store.seen([found(A), found(PHONE)], T, NET)
        store.seen([found(A)], T + 300, NET)
        self.assertFalse(Store._expired(store.get(PHONE), T + 2 * DAY, 30 * DAY))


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


class Important(unittest.TestCase):
    """#42: an important device missing longer than its time gives one "offline", and one "online" when it is back."""

    def setUp(self):
        self.store = Store(None)
        self.store.seen([found(A), found(B)], T, NET)
        self.store.update(B, {"important": 15})

    def scan(self, at, *keys):
        self.store.seen([found(key) for key in keys], at, NET)
        return self.store.important(set(keys), at)

    def test_offline_once_then_back_with_when_it_was_last_seen(self):
        self.assertEqual(self.scan(T + 600, A), [])                         # 10 minutes: not yet
        self.assertEqual(self.scan(T + 900, A), [(B, "offline", T)])        # 15 minutes: offline, last seen at T
        self.assertEqual(self.scan(T + 1200, A), [])                        # said once
        self.assertEqual(self.store.devices[B]["down"], T)
        self.assertEqual(self.scan(T + 2400, A, B), [(B, "online", T)])     # back: gone since T
        self.assertNotIn("down", self.store.devices[B])
        self.assertEqual(self.scan(T + 2460, A, B), [])

    def test_back_within_its_time_says_nothing(self):
        self.assertEqual(self.scan(T + 300, A), [])
        self.assertEqual(self.scan(T + 600, A, B), [])
        self.assertEqual(self.scan(T + 1200, A), [])                        # missing for 10 minutes since T + 600

    def test_the_mark_survives_a_restart(self):
        """ClarityNet was off: the time counts from the last time the device was seen, and the mark is in the file."""
        path = support.SANDBOX / self.id() / "devices.json"
        store = Store(path)
        store.seen([found(A), found(B)], T, NET)
        store.update(B, {"important": 5})
        store.seen([found(A)], T + 4 * 3600, NET)
        self.assertEqual(store.important({A}, T + 4 * 3600), [(B, "offline", T)])
        again = Store(path).load()
        again.seen([found(A)], T + 4 * 3600 + 60, NET)
        self.assertEqual(again.important({A}, T + 4 * 3600 + 60), [])     # not said again
        again.seen([found(A), found(B)], T + 5 * 3600, NET)
        self.assertEqual(again.important({A, B}, T + 5 * 3600), [(B, "online", T)])

    def test_a_known_device_with_a_new_address(self):
        self.store.update(A, {"known": True})
        fresh = self.store.seen([found(A, ip="192.168.1.99"), found(B, ip="192.168.1.98")], T + 60, NET)
        self.assertEqual(fresh, [[T + 60, A, "address", found(A)["ip"]]])   # B is not known: nothing
        self.assertEqual(self.store.events, [])                              # an alert, not activity

    def test_offline_and_back_are_logged(self):
        """#43: an important device's outage is in the activity (offline when last seen, back when seen again)."""
        self.scan(T + 900, A)
        self.scan(T + 2400, A, B)
        self.assertEqual([e for e in self.store.events if e[2] in ("offline", "online")], [[T, B, "offline"], [T + 2400, B, "online"]])


class Uptime(unittest.TestCase):
    """uptime(): from a device's stays and its network's watched stays, nothing else (H = one hour)."""
    H = 3600

    def test_always_there_is_100_and_no_outages(self):
        end = T + 10 * DAY
        self.assertEqual(uptime([[end - 9 * DAY, end]], [[end - 9 * DAY, end]], 0, end, GONE),
                         {"at": end, "day": 100.0, "week": 100.0, "outages": []})

    def test_outages_count_only_while_watched_newest_first(self):
        H, end = self.H, T + 10 * DAY
        watched = [[end - 8 * DAY, end - 2 * DAY], [end - DAY, end]]        # ClarityNet was off for a day
        stays = [[end - 8 * DAY, end - 3 * DAY], [end - 3 * DAY + H, end - 6 * H], [end - 5 * H, end]]
        got = uptime(stays, watched, 0, end, GONE)
        self.assertEqual(got["outages"], [[end - 6 * H, end - 5 * H], [end - 3 * DAY, end - 3 * DAY + H]])
        self.assertEqual(got["day"], round(100 * (1 - 1 / 24), 1))
        self.assertEqual(got["week"], round(100 * (1 - 2 / (6 * 24)), 1))   # 2 hours lost in 6 watched days (1 off)

    def test_the_window_edge_cuts_an_outage_and_no_data_is_none(self):
        H, end = self.H, T + 10 * DAY
        watched = [[end - 9 * DAY, end]]
        stays = [[end - 9 * DAY, end - 7 * DAY - H], [end - 7 * DAY + H, end]]   # away across the 7-day edge
        got = uptime(stays, watched, 0, end, GONE)
        self.assertEqual(got["outages"], [[end - 7 * DAY, end - 7 * DAY + H]])
        self.assertEqual(got["day"], 100.0)
        self.assertEqual(uptime(stays, [[end - 9 * DAY, end - 2 * DAY]], 0, end, GONE)["day"], None)   # not watched: no data
        self.assertEqual(uptime(stays, [], 0, end, GONE), {"at": end, "day": None, "week": None, "outages": []})

    def test_short_gaps_and_time_before_first_seen_are_not_outages(self):
        H, end = self.H, T + 10 * DAY
        watched = [[end - 9 * DAY, end]]
        missing_now = uptime([[end - 2 * H, end - 300]], watched, end - 2 * H, end, GONE)   # gone 5 min: under "Gone after"
        self.assertEqual((missing_now["outages"], missing_now["day"], missing_now["week"]), ([], 100.0, 100.0))
        still_out = uptime([[end - 2 * H, end - H]], watched, end - 2 * H, end, GONE)
        self.assertEqual((still_out["outages"], still_out["day"]), ([[end - H, end]], 50.0))

    def test_from_the_stays_a_store_keeps_and_the_file_gains_nothing(self):
        store = Store(None)
        for minute in range(0, 60, 5):
            store.seen([found(A), found(B)] if minute < 30 or minute > 50 else [found(B)], T + minute * 60, "home", NET)
        before = json.dumps(store.devices[A], sort_keys=True)
        store.update(A, {"important": 15})
        shown = store_mod.uptime(store.devices[A]["sessions"], store.watched("home"), store.devices[A]["first_seen"], T + 55 * 60, store.grace())
        self.assertEqual(shown["outages"], [[T + 25 * 60, T + 55 * 60]])
        self.assertEqual(json.dumps({k: v for k, v in store.devices[A].items() if k != "important"}, sort_keys=True), before)


class Calm(unittest.TestCase):
    """#43: network events in the activity, what the daily summary tells, and the quiet hours and summary settings."""

    def test_network_events_have_no_device(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store.note(T + 60, "internet_down")
        store.note(T + 960, "internet_back")
        self.assertEqual(store.recent()[:2], [{"t": T + 960, "key": "", "what": "internet_back", "name": ""},
                                              {"t": T + 60, "key": "", "what": "internet_down", "name": ""}])

    def test_day_counts_devices_new_ones_outages_and_internet_downtime(self):
        store = Store(None)
        store.seen([found(A)], T, NET)
        store.seen([found(A), found(B)], T + 600, NET)                       # B joins
        store.update(B, {"label": "Galaxy-Tab"})
        store.update(A, {"label": "NAS"})
        store.events += [[T + 700, A, "offline"], [T + 2200, A, "online"], [T + 3000, "", "internet_down"],
                         [T + 3300, "", "internet_back"], [T + 5000, "", "internet_down"]]     # still down at the end
        self.assertEqual(store.day(T, T + 5600), {"seen": 2, "new": ["Galaxy-Tab"], "outages": [["NAS", 1500]], "internet": [2, 900]})
        self.assertEqual(store.day(T + 2000, T + 5600)["outages"], [["NAS", 200]])           # cut to the time asked
        self.assertEqual(store.day(T + 90_000, T + 90_060), {"seen": 0, "new": [], "outages": [], "internet": [1, 60]})   # still down

    def test_quiet_hours_and_summary_settings(self):
        store = Store(None)
        with self.assertRaises(alerts.Invalid) as refused:
            store.configure({"quiet": {"on": True, "from": "07:00", "to": "07:00"}, "every": 300})
        self.assertEqual(str(refused.exception), "Pick two different times.")
        self.assertEqual((store.settings["quiet"], store.settings["every"]), (alerts.QUIET, 0))          # nothing changed
        with mock.patch.object(store_mod.time, "time", return_value=T):
            store.configure({"quiet": {"on": True}, "summary": {"on": True, "at": "21:30"}})
        self.assertEqual(store.settings["summary"], {"on": True, "at": "21:30", "since": T})          # tomorrow if 21:30 passed
        with mock.patch.object(store_mod.time, "time", return_value=T + 60):
            store.configure({"summary": {"on": True}})
        self.assertEqual(store.settings["summary"]["since"], T)                                      # nothing changed: kept

    def test_hand_edited_times_fall_back_to_the_defaults(self):
        path = support.SANDBOX / f"store-{self.id()}.json"
        path.write_text(json.dumps({"settings": {"quiet": {"on": True, "from": "9am", "to": "07:00"},
                                                 "summary": {"on": True, "at": "20:00", "since": T}}}), encoding="utf-8")
        store = Store(path).load()
        self.assertEqual((store.settings["quiet"], store.settings["summary"]), (alerts.QUIET, {"on": True, "at": "20:00", "since": T}))


class Changes(unittest.TestCase):
    def test_update_cleans_values(self):
        store = Store(None)
        store.update("k", {"label": "  Kitchen   speaker ", "kind": "toaster", "link": "cable", "watch": 1})
        self.assertEqual(store.devices["k"], {"label": "Kitchen speaker", "link": "cable", "watch": True})
        store.update("k", {"label": "x" * 99, "note": " n " * 300, "group": "Living room"})
        self.assertEqual((len(store.devices["k"]["label"]), len(store.devices["k"]["note"])), (60, 500))
        store.update("k", {"label": "", "watch": False, "link": None, "group": "  "})
        self.assertEqual(store.devices["k"], {"note": store.devices["k"]["note"]})

    def test_important_takes_5_15_or_60_minutes_and_keeps_the_device(self):
        """#42: "important" is minutes (5, 15 or 60); anything else removes it. An important device is set up, so it is
        never pruned, and turning it off forgets a waiting "back online"."""
        store = Store(None)
        for bad in (10, "15", 15.0, True, None, -5):
            store.update("k", {"important": bad})
            self.assertNotIn("important", store.devices["k"], bad)
        store.update("k", {"important": 15})
        self.assertEqual(store.devices["k"]["important"], 15)
        self.assertTrue(store_mod.set_up(store.devices["k"]))
        rec = {"important": 5, "first_seen": T - 60 * DAY, "last_seen": T - 40 * DAY, "present": False, "mac": "02:00:00:00:00:01"}
        self.assertFalse(Store._expired(rec, T, 30 * DAY))
        store.devices["k"]["down"] = T
        store.update("k", {"important": 0})
        self.assertEqual(store.devices["k"], {})

    def test_rules_defaults_and_choices(self):
        store = Store(None)
        self.assertEqual(store.rules(server=False), {"new": True, "watch": True, "important": True, "internet": True,
                                                     "scans": False, "address": False, "signin": False, "update": False})
        self.assertTrue(store.rule("scans", server=True))                 # scan problems matter most on a server
        store.configure({"rules": {"scans": False, "new": False}})
        self.assertEqual((store.rule("scans", True), store.rule("new", False), store.rule("watch", False)), (False, False, True))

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
        self.assertFalse(store.heard(PHONE, "Sams-Pixel", ""))   # missing from the last scan: coming back is news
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

    def test_the_tray_icon_option(self):
        """Settings > General > Show the ClarityNet icon in the notification area: on by default, a true or false only."""
        store = Store(None)
        self.assertIs(store.settings["tray"], True)
        store.configure({"tray": "no"})
        self.assertIs(store.settings["tray"], True)
        store.configure({"tray": False})
        self.assertIs(store.settings["tray"], False)

    def test_configure_accepts_only_the_offered_choices(self):
        store = Store(None)
        for bad in ({"every": 7}, {"every": "60"}, {"every": True}, {"keep": 99}, {"keep": 7.0}, {"new_net": True}, {"new_net": ["on"]},
                    {"gone": 7}, {"gone": "10"}, {"gone": 20.0}):
            store.configure(bad)
        for bad in ({"rules": {"new": 1}}, {"rules": {"new": "on"}}, {"rules": {"nope": True}}, {"rules": ["new"]},
                    {"rules": {"new": False, "watch": None}}):
            with self.assertRaises(ValueError):                         # a bad rule changes nothing, not even the good ones
                store.configure(dict(bad, every=300))
        self.assertEqual(store.settings, {"every": 0, "notify": False, "keep": 30, "asked": False, "internet": "", "new_net": "ask",
                                          "gone": 10, **UPDATES})
        store.configure({"every": 300, "notify": 1, "keep": 7, "gone": 20, "rules": {"signin": True}})
        store.configure({"rules": {"new": False}})                      # one rule at a time: the others stay
        self.assertEqual(store.settings, {"every": 300, "notify": True, "keep": 7, "asked": True, "new_net": "ask",   # a choice answers the offer
                                          "internet": "", "gone": 20, **dict(UPDATES, rules={"signin": True, "new": False})})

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
        store.seen([found(A)], T + 60 + GONE, NET)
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
        store.seen([found(A)], T + 60 + GONE, NET)                           # B and the phone left
        store.update(A, {"label": "NAS"})
        store.configure({"keep": 7})
        return store

    def test_each_kind_of_clear(self):
        store = self.filled()
        store.clear("history")
        self.assertFalse(any("history" in rec for rec in store.devices.values()))
        store.clear("sessions")                                              # presence and activity
        self.assertFalse(any("sessions" in rec for rec in store.devices.values()))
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
        store.configure({"every": 300, "keep": 99, "theme": "dark", "new_net": "off"})
        again = Store(self.path).load()
        self.assertEqual(again.devices["k"]["label"], "NAS")
        self.assertEqual(again.settings, {"every": 300, "notify": False, "keep": 30, "asked": True, "internet": "", "new_net": "off",
                                          "gone": 10, **UPDATES})
        self.assertEqual(json.loads(self.path.read_text(encoding="utf-8"))["version"], 2)
        again.seen([found(A)], T, NET)                                       # the first scan takes them in
        self.assertEqual(again.devices["k"]["label"], "NAS")
        again.save()
        self.assertNotIn("devices", json.loads(self.path.read_text(encoding="utf-8")))

    def test_a_1_0_file_keeps_its_devices_on_the_first_network(self):
        cafe = "c2:11:22:33:44:55"
        old = {"version": 1, "devices": {
            A: {"label": "TV", "first_seen": T, "net": "10.0.0.0/24"},              # set up: kept, whatever its range
            B: {"first_seen": T - 86400, "dhcp": "android_5f2c9a1b", "host": "android_5f2c9a1b", "net": NET,
                "sessions": [[T - 86400, T - 3600]]},                               # unnamed, same range: kept with what it said
            PHONE: {"known": True, "first_seen": T},
            cafe: {"first_seen": T, "net": "10.0.0.0/24"}},                        # unnamed, another range: left out
            "events": [[T, A, "joined"]]}
        self.path.write_text(json.dumps(old), encoding="utf-8")
        store = Store(self.path).load()
        store.seen([found("00:04:0e:5a:1c:90", "192.168.1.1", gateway=True), found(B)], T + 60, "00:04:0e:5a:1c:90", NET)
        self.assertEqual(set(store.devices), {A, B, PHONE, "00:04:0e:5a:1c:90"})
        self.assertEqual((store.get(B)["dhcp"], store.get(B)["first_seen"]), ("android_5f2c9a1b", T - 86400))
        self.assertEqual(store.name(B), "android_5f2c9a1b")
        self.assertNotIn("new", store.devices[B])
        self.assertNotIn("net", store.devices[B])
        self.assertEqual(store.events, [[T, A, "joined"]])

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
        self.assertIn(A, json.loads(self.path.read_text(encoding="utf-8"))["networks"][NET]["devices"])

    def test_small_file_for_a_busy_week(self):
        store = Store(self.path)
        visitors = [f"f6:00:00:00:{i // 256:02x}:{i % 256:02x}" for i in range(400)]
        for hour in range(7 * 24):
            here = [found(A), found(B)] + [found(mac) for mac in visitors[hour * 2 % 400: hour * 2 % 400 + 6]]
            store.seen(here, T + hour * 3600, NET)
        store.flush()
        self.assertLess(self.path.stat().st_size, 400_000)
        self.assertLessEqual(len(store.events), store_mod.EVENTS)



class Updates(unittest.TestCase):
    def setUp(self):
        self.path = support.SANDBOX / f"devices-{self.id()}.json"

    def test_automatic_updates_setting(self):
        store = Store(self.path)
        self.assertTrue(store.settings["updates"])                       # on for everyone
        for bad in ({"updates": 1}, {"updates": "off"}, {"updates": None}):
            store.configure(bad)
            self.assertTrue(store.settings["updates"])
        store.configure({"updates": False})
        self.assertFalse(Store(self.path).load().settings["updates"])

    def test_what_the_updater_remembers(self):
        store = Store(self.path)
        store.set_update(update_checked=123, updated_to="1.2.0", update_later={"version": "1.2.0", "until": 9, "skip": False}, every=60)
        again = Store(self.path).load()
        self.assertEqual((again.settings["update_checked"], again.settings["updated_to"]), (123, "1.2.0"))
        self.assertEqual(again.settings["update_later"]["until"], 9)
        self.assertEqual(again.settings["every"], 0)                     # only the updater's own fields

    def test_hand_edited_update_values_are_forgotten(self):
        self.path.write_text(json.dumps({"version": 2, "settings": {"updates": "yes", "update_later": "soon", "update_tries": 3,
                                                                    "updated_to": 5, "update_checked": "x", "update_alerted": 1,
                                                                    "rules": ["new"]}}), encoding="utf-8")
        store = Store(self.path).load()
        self.assertEqual({k: store.settings[k] for k in UPDATES}, {**UPDATES, "updates": True})

    def test_limited_data_per_network(self):
        store = Store(self.path)
        store.seen([found("aa:bb:cc:00:00:01")], 1000.0, "home", NET)
        self.assertIsNone(store.limited_choice())                        # follow the system
        store.set_networks(["home"], {"limited": True})
        self.assertTrue(store.limited_choice())
        self.assertTrue(store.networks_list()[0]["limited"])
        store.set_networks(["home"], {"limited": None})
        self.assertIsNone(Store(self.path).load().limited_choice())
        for bad in (1, "yes", []):
            with self.assertRaises(ValueError):
                store.set_networks(["home"], {"limited": bad})


ROUTER = "00:04:0e:5a:1c:90"


class Backup(unittest.TestCase):
    """#51: download a backup, and restore it (preview, add, replace) here or on a new copy."""

    def setUp(self):
        self.path = support.SANDBOX / f"backup-{self.id()}.json"

    def laptop(self):
        """A copy with two networks, named devices, a group, a note, history and activity, and update and alert state."""
        store = Store(support.SANDBOX / f"laptop-{self.id()}.json")
        store.seen([found(ROUTER, "192.168.1.1", gateway=True), found(A), found(B, **{"self": True})], T, ROUTER, NET)
        store.seen([found(ROUTER, "192.168.1.1", gateway=True), found(A), found(B, **{"self": True}), found(PHONE, "192.168.1.30")], T + 60, ROUTER, NET)
        store.update(A, {"label": "NAS", "group": "Office", "note": "<b>under the desk</b>", "important": 15})
        store.update(PHONE, {"label": "Sam's phone", "watch": True})
        store.seen([found("00:aa:bb:cc:dd:01", "10.0.0.1", gateway=True), found(A, "10.0.0.7")], T + 120, "00:aa:bb:cc:dd:01", "10.0.0.0/24")
        store.set_networks(["00:aa:bb:cc:dd:01"], {"name": "Cafe"})
        store.configure({"every": 900, "keep": 7, "rules": {"address": True}})
        store.set_update(update_checked=T, update_later={"version": "1.2.0", "until": T, "skip": False}, updated_to="1.1.4")
        store.set_alerting(channels=[{"id": "p1", "type": "ntfy", "topic": "secret-topic"}], alert_link="http://nas.home:8765")
        return store

    def test_backup_holds_lists_and_normal_settings_never_secrets_or_update_state(self):
        text = self.laptop().export()
        data = json.loads(text)
        self.assertEqual((data["version"], data["backup"]["app"]), (2, store_mod.version_text()))
        self.assertEqual(set(data["settings"]), set(store_mod.BACKUP_SETTINGS))
        self.assertEqual((data["settings"]["every"], data["settings"]["rules"]), (900, {"address": True}))
        self.assertEqual(data["networks"][ROUTER]["devices"][A]["label"], "NAS")
        for never in (*store_mod.UPDATE_FIELDS, "channels", "alert_link", "secret-topic", "nas.home", "password", "token", "secret", "cookie"):
            self.assertNotIn(never, text, never)

    def test_round_trip_to_a_new_copy(self):
        laptop = self.laptop()
        fresh = Store(self.path)
        counts = fresh.restore(json.loads(laptop.export()), "replace")
        self.assertEqual(counts, {"networks": 2, "devices": 6, "named": 2, "groups": 1, "made": mock.ANY})
        again = Store(self.path).load()                                          # saved at once
        mine = json.loads(json.dumps(laptop.networks))
        for network in mine.values():
            for rec in network["devices"].values():
                rec.pop("self", None)                                            # the laptop is just a device on the new copy
        self.assertEqual(again.networks, mine)
        self.assertEqual(again.current, laptop.current)
        self.assertEqual(again.settings["every"], 0)                             # settings stay unless asked
        self.assertEqual(again.settings["channels"], [])

    def test_settings_come_too_only_when_asked_and_a_server_keeps_scanning(self):
        backup = json.loads(self.laptop().export())
        backup["settings"]["every"] = 0
        server = Store(self.path)
        server.configure({"every": 300})
        server.restore(backup, "add", settings=True, server=True)
        self.assertEqual((server.settings["every"], server.settings["keep"], server.settings["rules"]), (300, 7, {"address": True}))
        desktop = Store(None)
        desktop.restore(backup, "add", settings=True)
        self.assertEqual(desktop.settings["every"], 0)
        self.assertEqual(desktop.settings["update_checked"], 0)                 # never the laptop's update state

    def test_add_fills_only_empty_fields_and_joins_history(self):
        backup = json.loads(self.laptop().export())
        here = Store(self.path)
        here.seen([found(ROUTER, "192.168.1.1", gateway=True), found(A), found(PHONE, "192.168.1.31")], T + 3600, ROUTER, NET)
        here.update(A, {"label": "Backup disk"})                                 # named here: kept
        here.seen([found(ROUTER, "192.168.1.1", gateway=True), found(A), found(PHONE, "192.168.1.31")], T + 3660, ROUTER, NET)
        before = len(here.devices[A]["history"])
        here.restore(backup, "add")
        nas = here.devices[A]
        self.assertEqual((nas["label"], nas["group"], nas["note"], nas["important"]), ("Backup disk", "Office", "<b>under the desk</b>", 15))
        self.assertEqual(nas["first_seen"], T)                                  # the earlier first seen
        self.assertEqual(len(nas["history"]), min(HISTORY, before + len(backup["networks"][ROUTER]["devices"][A]["history"])))
        self.assertEqual([stay[0] for stay in nas["sessions"]], [T, T + 3600])
        self.assertEqual(here.devices[PHONE]["label"], "Sam's phone")
        self.assertEqual(here.devices[PHONE]["ip"], "192.168.1.31")             # what this copy saw stays
        self.assertIn(B, here.devices)                                           # the laptop, as a device
        self.assertNotIn("self", here.devices[B])
        self.assertIn([T + 60, PHONE, "joined"], here.events)
        self.assertEqual(here.networks["00:aa:bb:cc:dd:01"]["name"], "Cafe")    # a network only the backup knew
        self.assertEqual(here.current, ROUTER)
        here.restore(backup, "add")                                              # twice: nothing doubles
        self.assertEqual(len(here.events), len(set(map(tuple, here.events))))
        self.assertEqual([stay[0] for stay in here.devices[A]["sessions"]], [T, T + 3600])

    def test_replace_drops_what_was_here(self):
        here = Store(self.path)
        here.seen([found("00:99:99:99:99:01", "172.16.0.1", gateway=True)], T, "00:99:99:99:99:01", "172.16.0.0/24")
        here.restore(json.loads(self.laptop().export()), "replace")
        self.assertEqual(set(here.networks), {ROUTER, "00:aa:bb:cc:dd:01"})

    def test_preview_changes_nothing(self):
        here = Store(self.path)
        here.update("k", {"label": "Kept"})
        written = self.path.read_text(encoding="utf-8")
        counts = here.restore(json.loads(self.laptop().export()), "preview")
        self.assertEqual((counts["networks"], counts["devices"], counts["named"]), (2, 6, 2))
        self.assertEqual(self.path.read_text(encoding="utf-8"), written)
        self.assertEqual(here.networks, {})
        with self.assertRaises(ValueError):
            here.restore(json.loads(self.laptop().export()), "merge")

    def test_bad_files_are_refused_with_a_reason_and_change_nothing(self):
        good = json.loads(self.laptop().export())
        nas = ["networks", ROUTER, "devices", A]

        def changed(path, value):
            data = json.loads(json.dumps(good))
            spot = data
            for step in path[:-1]:
                spot = spot[step]
            spot[path[-1]] = value
            return data
        here = Store(self.path)
        here.update("k", {"label": "Kept"})
        written = self.path.read_text(encoding="utf-8")
        for data, said in (([1, 2], "isn't a ClarityNet backup"), ({"devices": {}}, "isn't a ClarityNet backup"),
                           (dict(good, version="2"), "isn't a ClarityNet backup"), (dict(good, version=3), "newer ClarityNet"),
                           (dict(good, extra=1), r"doesn't know \(extra\)"),
                           (changed([*nas, "colour"], "red"), r"doesn't know \(colour\)"),
                           (changed(["settings", "theme"], "dark"), r"doesn't know \(theme\)"),
                           (changed([*nas, "ip"], "--flood"), r"a device has a wrong value \(ip\)"),
                           (changed([*nas, "mac"], "AA:BB"), r"wrong value \(mac\)"),
                           (changed([*nas, "first_seen"], "yesterday"), r"wrong value \(first_seen\)"),
                           (changed([*nas, "history"], [[1, 2, 3]]), r"wrong value \(history\)"),
                           (changed([*nas, "label"], ["x"]), r"wrong value \(label\)"),
                           (changed([*nas, "sessions"], [[5, 1]]), r"wrong value \(sessions\)"),
                           (changed(["networks", ROUTER, "events"], [[T, A, "exploded"]]), r"doesn't know \(exploded\)"),
                           (changed(["networks", ROUTER, "router"], 5), r"a network has a wrong value \(router\)"),
                           (changed(["networks", "x" * 65], {}), "no usable name"),
                           (changed(["networks", ROUTER, "devices"], []), "can't be read")):
            for mode in ("preview", "add", "replace"):
                with self.assertRaisesRegex(alerts.Invalid, said):
                    here.restore(data, mode, settings=True)
        self.assertEqual(self.path.read_text(encoding="utf-8"), written)

    def test_hostile_values_are_tidied_like_normal_input(self):
        backup = json.loads(self.laptop().export())
        rec = backup["networks"][ROUTER]["devices"][A]
        rec.update(label="<img src=x onerror=alert(1)>" + "x" * 500, note="n" * 9000, host="evil\x1b\nname", kind="rocket",
                   group="   ", important=7)
        backup["settings"].update(every=12, keep="forever", internet="--flood", rules={"new": "yes", "boom": True})
        here = Store(None)
        here.restore(backup, "replace", settings=True)
        nas = here.networks[ROUTER]["devices"][A]
        self.assertEqual(nas["label"], ("<img src=x onerror=alert(1)>" + "x" * 500)[:60])   # text, cut: the page escapes it
        self.assertEqual((len(nas["note"]), nas["host"]), (500, "evil name"))
        self.assertNotIn("kind", nas)
        self.assertNotIn("group", nas)
        self.assertNotIn("important", nas)
        self.assertEqual((here.settings["every"], here.settings["keep"], here.settings["internet"], here.settings["rules"]), (0, 30, "", {}))

    def test_a_1_0_file_restores_like_it_loads(self):
        old = {"version": 1, "settings": {"every": 300}, "devices": {
            A: {"label": "TV", "first_seen": T, "net": "10.0.0.0/24"},
            B: {"first_seen": T, "host": "android-1", "net": NET},
            "c2:11:22:33:44:55": {"first_seen": T, "net": "10.0.0.0/24"}},
            "events": [[T, A, "joined"], [T, "c2:11:22:33:44:55", "joined"]]}
        self.assertEqual(Store(None).restore(old, "preview")["made"], None)
        here = Store(self.path)
        here.seen([found(ROUTER, "192.168.1.1", gateway=True)], T + 60, ROUTER, NET)
        here.restore(old, "add")
        self.assertEqual(set(here.devices), {ROUTER, A, B})                     # as at a first scan (_carried)
        self.assertEqual(here.devices[A]["label"], "TV")
        self.assertEqual(here.events, [[T, A, "joined"]])
        empty = Store(None)                                                      # no scan yet: they wait for the first one
        empty.restore(old, "replace")
        empty.seen([found(ROUTER, "192.168.1.1", gateway=True)], T + 60, ROUTER, NET)
        self.assertEqual(set(empty.devices), {ROUTER, A, B})

    def test_load_tidies_broken_settings(self):
        self.path.write_text(json.dumps({"version": 2, "settings": {"every": True, "keep": 99, "notify": "yes", "new_net": 5}}), encoding="utf-8")
        settings = Store(self.path).load().settings
        self.assertEqual((settings["every"], settings["keep"], settings["notify"], settings["new_net"]), (0, 30, False, "ask"))


if __name__ == "__main__":
    unittest.main()
