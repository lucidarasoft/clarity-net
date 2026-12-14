# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""scanner.py: finding the network, the scan pipeline (on fakes), the demo, alerts and the schedule."""

import ipaddress
import threading
import time
import unittest
from unittest import mock

import support  # noqa: F401  (sandbox and path first)
import claritynet
from claritynet import alerts as alerting, scanner
from claritynet.alerts import Alerts as Channels
from claritynet.scanner import Scanner
from claritynet.store import Store
from claritynet.system import ScanError

ROUTER, ME, NAS, PHONE = "192.168.1.1", "192.168.1.2", "192.168.1.3", "192.168.1.4"
ROUTER_MAC, MY_MAC = "00:04:0e:5a:1c:90", "a4:83:e7:3b:77:10"


class Wake:
    """Stands in for Scanner.wake: each wait is one round of the schedule; after `rounds` rounds it stops the loop."""

    class Stop(Exception):
        pass

    def __init__(self, rounds=1):
        self.rounds, self.waits = rounds, []

    def wait(self, seconds):
        if len(self.waits) == self.rounds:
            raise self.Stop
        self.waits.append(seconds)
        return False

    def clear(self):
        pass


def no_sleep():
    """The scanner waits for slow devices and the demo plays out slowly; tests don't wait."""
    return mock.patch.object(scanner.time, "sleep")


class Network(unittest.TestCase):
    def patched(self, ip, prefix, gateways=(ROUTER,), bridge=False):
        return [mock.patch.object(scanner, "local_ip", return_value=ip),
                mock.patch.object(scanner, "interface_details", return_value=(prefix, MY_MAC, "Wi-Fi")),
                mock.patch.object(scanner, "default_gateways", return_value=list(gateways)),
                mock.patch.object(scanner, "link_type", return_value="wifi"),
                mock.patch.object(scanner, "in_docker_bridge", return_value=bridge)]

    def find(self, ip, prefix, chosen=None, gateways=(ROUTER,), bridge=False):
        patches = self.patched(ip, prefix, gateways, bridge)
        for patch in patches:
            patch.start()
        try:
            return scanner.find_network(chosen)
        finally:
            for patch in patches:
                patch.stop()

    def test_home_network(self):
        found = self.find(ME, 24)
        self.assertEqual((str(found["net"]), found["me"], found["gateway"], found["trimmed"], found["link"]),
                         ("192.168.1.0/24", ME, ROUTER, False, "wifi"))

    def test_big_network_is_trimmed_to_the_nearest_addresses(self):
        found = self.find("10.1.2.3", 16, gateways=("10.1.0.1",))
        self.assertEqual((str(found["net"]), found["trimmed"], found["gateway"]), ("10.1.2.0/24", True, ""))

    def test_unknown_prefix_means_a_slash_24(self):
        self.assertEqual(str(self.find(ME, None)["net"]), "192.168.1.0/24")

    def test_offline_and_public_address_are_explained(self):
        with self.assertRaisesRegex(ScanError, "isn't connected"):
            self.find(None, None)
        with self.assertRaisesRegex(ScanError, "public address"):
            self.find("8.8.4.4", 24)

    def test_docker_bridge_network_is_explained_and_not_scanned(self):
        with self.assertRaisesRegex(ScanError, r"inside Docker's own network .* --network host"):
            self.find("172.17.0.2", 16, gateways=("172.17.0.1",), bridge=True)
        chosen = ipaddress.ip_network("192.168.7.0/24")     # --subnet is the way out of a wrong guess
        self.assertEqual(self.find("172.17.0.2", 16, chosen=chosen, bridge=True)["net"], chosen)

    def test_chosen_range_works_offline(self):
        found = self.find(None, None, chosen=ipaddress.ip_network("192.168.7.0/24"))
        self.assertEqual((str(found["net"]), found["me"]), ("192.168.7.0/24", ""))


class FakeLookups:
    """NameLookups without the network: the router names the NAS; the phone answered only multicast DNS."""

    def __init__(self):
        self.mdns, self.bonjour = {}, {"192.168.1.6": "Sam's iPhone", "10.9.9.9": "Elsewhere"}
        self.upnp = {NAS: {"model": "Synology DS220+"}}

    def browse(self, addresses, local=""):
        pass

    def start(self, addresses):
        pass

    def wait(self, seconds):
        return {NAS: "nas.lan", "192.168.1.6": "Sam's iPhone"}


def fake_ping(ip):
    return {ROUTER: (1.2, 64), NAS: (0.8, 64), "1.1.1.1": (14.2, 57)}.get(ip)


def fake_knock(ip, port, timeout=0.6):
    if ip == PHONE and port == 62078:
        return "open", 4.0
    if ip == NAS and (port == 443 or (port == 80 and timeout == 2)):    # port 80 answers only when asked slowly
        return "open", 1.0
    if ip == NAS:
        return "closed", 0.5
    return None, None


class Pipeline(unittest.TestCase):
    def scan(self, internet="", said=True, knock=fake_knock):
        """One scan on fakes. `internet`: the internet check's target; `said`: the system's own internet check;
        `knock`: the port knock. Every address pinged ends up in self.pinged."""
        self.pinged = []

        def ping(ip):
            self.pinged.append(ip)
            return fake_ping(ip)
        arp = {ROUTER: ROUTER_MAC, NAS: "00:11:32:d4:90:6a", PHONE: "f6:1b:2c:9d:40:7e",
               "192.168.1.5": ROUTER_MAC}                                     # the router answering for nobody
        network = {"net": ipaddress.ip_network("192.168.1.0/29"), "me": ME, "mac": MY_MAC, "gateway": ROUTER,
                   "trimmed": False, "link": "cable"}
        with no_sleep(), mock.patch.object(scanner, "find_network", return_value=network), \
                mock.patch.object(scanner, "ping", ping), mock.patch.object(scanner, "knock", knock), \
                mock.patch.object(scanner, "online", return_value=said), \
                mock.patch.object(scanner, "neighbours", return_value=arp), mock.patch.object(scanner, "nudge"), \
                mock.patch.object(scanner, "NameLookups", FakeLookups), \
                mock.patch.object(Scanner, "plan_checks"):            # port checks run in a thread: tested on their own
            sweep = Scanner(store=Store(None))
            sweep.store.configure({"internet": internet})
            sweep.run()
        return sweep, {device["ip"]: device for device in sweep.devices}

    def rescan(self, sweep):
        """One more scan of the same fakes, by the same scanner."""
        arp = {ROUTER: ROUTER_MAC, NAS: "00:11:32:d4:90:6a", PHONE: "f6:1b:2c:9d:40:7e"}
        network = {"net": ipaddress.ip_network("192.168.1.0/29"), "me": ME, "mac": MY_MAC, "gateway": ROUTER,
                   "trimmed": False, "link": "cable"}
        with no_sleep(), mock.patch.object(scanner, "find_network", return_value=network), \
                mock.patch.object(scanner, "ping", fake_ping), mock.patch.object(scanner, "knock", fake_knock), \
                mock.patch.object(scanner, "online", return_value=True), \
                mock.patch.object(scanner, "neighbours", return_value=arp), mock.patch.object(scanner, "nudge"), \
                mock.patch.object(scanner, "NameLookups", FakeLookups), mock.patch.object(Scanner, "plan_checks"):
            sweep.run()
        return {device["ip"]: device for device in sweep.devices}

    def test_who_is_found_and_how(self):
        sweep, by_ip = self.scan()
        self.assertEqual(sweep.error, "")
        self.assertEqual(list(by_ip), [ROUTER, ME, NAS, PHONE, "192.168.1.6"])        # sorted, the proxy answer dropped
        self.assertEqual({ip: d["via"] for ip, d in by_ip.items()},
                         {ROUTER: "ping", ME: "", NAS: "ping", PHONE: "tcp", "192.168.1.6": "mdns"})
        self.assertTrue(by_ip[ME]["self"] and by_ip[ME]["responding"])
        self.assertEqual((by_ip[ME]["mac"], by_ip[ME]["link"]), (MY_MAC, "cable"))
        self.assertTrue(by_ip[ROUTER]["gateway"])
        self.assertEqual(by_ip[NAS]["host"], "nas.lan")
        self.assertEqual((by_ip[NAS]["model"], by_ip[ROUTER]["model"]), ("Synology DS220+", ""))
        self.assertEqual(sweep.network["cidr"], "192.168.1.0/29")

    def test_a_scan_knocks_only_two_doors_and_only_where_ping_got_no_answer(self):
        knocked = []

        def knock(ip, port, timeout=0.6):
            knocked.append((ip, port))
            return fake_knock(ip, port, timeout)
        _, by_ip = self.scan(knock=knock)
        self.assertTrue(knocked)
        self.assertEqual({port for _, port in knocked}, set(scanner.QUICK_PORTS))
        self.assertFalse({ip for ip, _ in knocked} & {ROUTER, NAS, ME})     # they answered ping
        self.assertEqual((by_ip[PHONE]["ports"], by_ip[PHONE]["ms"], by_ip[NAS]["ports"]), ([62078], 4.0, []))

    def test_a_port_check_knocks_one_port_at_a_time_and_is_remembered(self):
        sweep, _ = self.scan()
        net, key, knocked = sweep.network["id"], "00:11:32:d4:90:6a", []

        def knock(ip, port, timeout):
            knocked.append(port)
            return fake_knock(ip, port, 2)
        sweep.checking[key] = [0, len(scanner.SERVICES)]
        with mock.patch.object(scanner, "knock", knock), no_sleep() as slept:
            sweep._check_one(net, key, NAS, tuple(scanner.SERVICES))
        self.assertEqual(knocked, list(scanner.SERVICES))
        self.assertEqual([c.args for c in slept.call_args_list], [(scanner.PORT_GAP,)] * (len(scanner.SERVICES) - 1))
        self.assertEqual(sweep.checking, {})
        self.assertEqual(sweep.store.get(key)["ports"], [80, 443])
        shown = next(d for d in sweep.snapshot()["devices"] if d["ip"] == NAS)
        self.assertEqual(([s["port"] for s in shown["services"]], shown["checking"], bool(shown["checked"])), ([80, 443], None, True))
        self.assertEqual(self.rescan(sweep)[NAS]["ports"], [80, 443])       # later scans keep what the check found

    def test_check_more_ports_knocks_about_100_one_at_a_time_and_keeps_them(self):
        sweep, _ = self.scan()
        net, key, knocked = sweep.network["id"], "00:11:32:d4:90:6a", []
        self.assertTrue(90 <= len(scanner.MORE_SERVICES) <= 110)
        self.assertEqual(list(scanner.MORE_SERVICES), sorted(scanner.MORE_SERVICES))
        self.assertLessEqual(scanner.SERVICES.items(), scanner.MORE_SERVICES.items())      # today's 15, same labels

        def knock(ip, port, timeout):
            knocked.append(port)
            return ("open", 1.0) if port in (443, 8123) else ("closed", 0.5)
        with mock.patch.object(scanner.threading, "Thread") as thread:
            sweep.check_services([key], deep=True)
        self.assertEqual(sweep.checking[key], [0, len(scanner.MORE_SERVICES)])
        ports = thread.call_args.kwargs["args"][2]
        self.assertEqual(ports, tuple(scanner.MORE_SERVICES))
        with mock.patch.object(scanner, "knock", knock), no_sleep() as slept:
            sweep._check_one(net, key, NAS, ports)
        self.assertEqual(knocked, list(scanner.MORE_SERVICES))
        self.assertEqual([c.args for c in slept.call_args_list], [(scanner.PORT_GAP,)] * (len(scanner.MORE_SERVICES) - 1))
        shown = next(d for d in sweep.snapshot()["devices"] if d["ip"] == NAS)
        self.assertEqual(shown["services"], [{"label": "Secure web page", "port": 443, "url": f"https://{NAS}/"},
                                             {"label": "Home Assistant", "port": 8123, "url": f"http://{NAS}:8123/"}])
        self.assertEqual(shown["web"], f"https://{NAS}/")
        sweep.checking[key] = [0, len(scanner.SERVICES)]
        with mock.patch.object(scanner, "knock", fake_knock), no_sleep():
            sweep._check_one(net, key, NAS, tuple(scanner.SERVICES))           # the daily check: only its 15 change
        self.assertEqual(sweep.store.get(key)["ports"], [443, 8123])

    def test_a_check_ends_early_when_the_device_leaves_and_keeps_what_it_found(self):
        sweep, _ = self.scan()
        net, key = sweep.network["id"], "00:11:32:d4:90:6a"
        sweep.checking[key] = [0, len(scanner.MORE_SERVICES)]

        def knock(ip, port, timeout):
            if port == 80:                                                    # the next scan no longer finds it
                sweep.devices = [d for d in sweep.devices if d["ip"] != NAS]
            return ("open", 1.0) if port in (22, 80) else (None, None)
        with mock.patch.object(scanner, "knock", knock), no_sleep():
            sweep._check_one(net, key, NAS, tuple(scanner.MORE_SERVICES))
        self.assertEqual(sweep.store.get(key)["ports"], [22, 80])
        self.assertEqual(sweep.checking, {})

    def test_only_important_devices_carry_uptime(self):
        sweep, _ = self.scan()
        sweep.store.update("00:11:32:d4:90:6a", {"important": 15})
        shown = {d["ip"]: d for d in sweep.snapshot()["devices"]}
        self.assertEqual(set(shown[NAS]["uptime"]), {"at", "day", "week", "outages"})
        self.assertNotIn("uptime", shown[PHONE])
        first = sweep.snapshot()
        self.assertEqual(first, sweep.snapshot())                           # the same until the next scan: polls stay 204

    def test_background_checks_never_check_more_ports(self):
        sweep, _ = self.scan()
        with mock.patch.object(scanner.threading, "Thread") as thread:
            sweep.plan_checks()
        self.assertEqual(thread.call_args.kwargs["args"][2], tuple(scanner.SERVICES))
        self.assertTrue(all(of == len(scanner.SERVICES) for _, of in sweep.checking.values()))

    def test_checks_run_on_their_own_only_where_port_checks_are_on_and_due(self):
        sweep, _ = self.scan()
        net = sweep.network["id"]
        self.assertTrue(sweep.store.port_checks(net))                       # the first network: on
        sweep.store.checked(net, "00:11:32:d4:90:6a", [80], [80], time.time())   # checked just now: not due
        with mock.patch.object(sweep, "check_services") as check:
            sweep.plan_checks()
        due = check.call_args.args[0]
        self.assertIn("f6:1b:2c:9d:40:7e", due)
        self.assertNotIn("00:11:32:d4:90:6a", due)
        self.assertNotIn(MY_MAC, due)
        sweep.store.set_networks([net], {"ports": False})
        with mock.patch.object(sweep, "check_services") as check:
            sweep.plan_checks()
        check.assert_not_called()

    def test_check_services_only_for_present_devices_and_once_at_a_time(self):
        sweep, _ = self.scan()
        for bad in (["nowhere"], [MY_MAC]):                                 # unknown, or this computer
            with self.assertRaises(ValueError):
                sweep.check_services(bad)
        sweep.checking["00:11:32:d4:90:6a"] = [3, 15]
        with mock.patch.object(scanner.threading, "Thread") as thread:
            sweep.check_services(["00:11:32:d4:90:6a"])                     # running already: not again
            thread.assert_not_called()
            sweep.check_services(["f6:1b:2c:9d:40:7e"])
            self.assertEqual(thread.call_args.kwargs["args"][1], {"f6:1b:2c:9d:40:7e": PHONE})
        self.assertEqual(sweep.checking["f6:1b:2c:9d:40:7e"], [0, len(scanner.SERVICES)])

    def test_results_reach_the_store_and_snapshot(self):
        sweep, _ = self.scan()
        shot = sweep.snapshot()
        self.assertEqual(len(shot["devices"]), 5)
        self.assertEqual((shot["scanning"], shot["progress"], shot["scan"], shot["demo"]), (False, 1.0, 1, False))
        self.assertIn("00:11:32:d4:90:6a", sweep.store.devices)


    def test_the_network_is_known_by_its_router(self):
        sweep, _ = self.scan()
        self.assertEqual((sweep.network["id"], sweep.network["router"]), (ROUTER_MAC, ROUTER_MAC))
        self.assertEqual(sweep.snapshot()["networks"][0]["id"], ROUTER_MAC)

    def test_internet_check_is_off_by_default_and_pings_nothing_outside(self):
        sweep, _ = self.scan()
        self.assertTrue(all(ip.startswith("192.168.1.") for ip in self.pinged))
        self.assertEqual(sweep.snapshot()["internet"], {"online": True, "target": "", "ms": None})

    def test_internet_check_pings_the_chosen_address_once(self):
        sweep, _ = self.scan("1.1.1.1", said=None)
        self.assertEqual(self.pinged.count("1.1.1.1"), 1)
        self.assertEqual(sweep.snapshot()["internet"], {"online": True, "target": "1.1.1.1", "ms": 14.2})   # an answer means online
        sweep.store.configure({"internet": "off"})
        self.assertEqual(sweep.snapshot()["internet"], {"online": True, "target": "", "ms": None})          # the old time goes at once

    def test_no_internet_answer_keeps_what_the_system_said(self):
        sweep, _ = self.scan("8.8.8.8", said=False)
        self.assertEqual(sweep.snapshot()["internet"], {"online": False, "target": "8.8.8.8", "ms": None})


class Runs(unittest.TestCase):
    def test_problems_end_up_in_error_and_on_done_still_runs(self):
        done = []
        sweep = Scanner(store=Store(None), on_done=done.append)
        with mock.patch.object(Scanner, "_scan", side_effect=ScanError("No network.")):
            sweep.run()
        self.assertEqual((sweep.error, sweep.scanning, done), ("No network.", False, [sweep]))
        with mock.patch.object(Scanner, "_scan", side_effect=RuntimeError("boom")):
            sweep.run()
        self.assertIn("Something unexpected stopped the scan (RuntimeError: boom)", sweep.error)

    def test_home_assistant_hears_only_after_a_scan_that_worked(self):
        """#56: presence goes to Home Assistant after each good scan (a failed one would make every device look away)."""
        shared = mock.Mock()
        sweep = Scanner(store=Store(None), mqtt=shared)
        sweep.share()                                                    # no scan yet
        with mock.patch.object(Scanner, "_scan", side_effect=ScanError("No network.")):
            sweep.run()
        shared.sync.assert_not_called()
        with mock.patch.object(Scanner, "_scan", return_value=[]):
            sweep.run()
        shared.sync.assert_called_once()
        self.assertEqual(shared.sync.call_args[0][0]["devices"], [])
        self.assertEqual(sweep.snapshot()["mqtt"], shared.state.return_value)

    def test_start_runs_once_at_a_time(self):
        sweep = Scanner(store=Store(None))
        with mock.patch.object(Scanner, "run") as run:
            self.assertTrue(sweep.start())
            self.assertFalse(sweep.start())                              # still marked as scanning
            for _ in range(50):
                if run.called:
                    break
                time.sleep(0.02)
        run.assert_called_once()

    def test_listen(self):
        with mock.patch.object(scanner.DhcpListener, "start", return_value=True) as start:
            sweep = Scanner(store=Store(None))
            sweep.listen()
            self.assertTrue(sweep.snapshot()["hearing"])
            demo = Scanner(demo=True, store=Store(None))
            demo.listen()
            self.assertFalse(demo.snapshot()["hearing"])
        start.assert_called_once()

    def test_a_device_that_joins_starts_a_scan(self):
        sweep = Scanner(store=Store(None))
        sweep.scans, sweep._done_at = 1, time.monotonic() - 60
        with mock.patch.object(sweep, "start") as start, mock.patch.object(sweep.store, "heard", side_effect=[False, True, False]):
            sweep._heard("f6:1b:2c:9d:40:7e", "Sams-Pixel", "Android 14")                 # new: scan now
            self.assertEqual(start.call_count, 1)
            sweep._heard("00:11:32:d4:90:6a", "nas", "")                                  # already here: no scan
            sweep._done_at = time.monotonic()
            sweep._heard("ce:44:19:a0:5b:22", "Pixel", "")                                # a scan just finished: wait
        self.assertEqual(start.call_count, 1)

    def test_demo(self):
        sweep = Scanner(demo=True, store=Store(None))
        with no_sleep():
            sweep.run()
            first = sweep.snapshot()
            sweep.run()
            second = sweep.snapshot()
        present = [d for d in first["devices"] if not d["away"]]
        self.assertEqual((len(present), first["demo"], first["startup"], first["error"]), (15, True, None, ""))
        self.assertEqual((first["version"], first["build"]), (claritynet.__version__, claritynet.__build__))
        self.assertEqual([d["name"] for d in first["devices"] if d["away"]], ["Old-Laptop"])
        self.assertTrue(first["events"])
        self.assertEqual(first["internet"], {"online": True, "target": "", "ms": None})
        sweep.store.configure({"internet": "google"})
        with no_sleep():
            sweep.run()
        self.assertTrue(11 <= sweep.snapshot()["internet"]["ms"] <= 19)
        self.assertEqual(len([d for d in second["devices"] if not d["away"]]), 16)          # a guest came
        self.assertIn("Guest-iPad", [d["name"] for d in second["devices"] if d["joined"]])
        self.assertEqual([(n["name"], n["connected"]) for n in first["networks"][:3]], [("Home", True), ("Cafe", False), ("Office", False)])
        nets = first["networks"]                                           # the trips: enough to search, filter and clean up
        self.assertGreaterEqual(len(nets), 20)
        self.assertEqual(len({n["id"] for n in nets}), len(nets))
        self.assertTrue(any(n["alerts"] for n in nets[1:]) and all(n["asked"] for n in nets))
        self.assertTrue(any(time.time() - n["last_seen"] > 30 * 86400 for n in nets))
        self.assertTrue(all(n["devices"] >= 1 for n in nets))
        cafe = sweep.snapshot(first["networks"][1]["id"])                  # a past network: its own devices, all away
        self.assertEqual(cafe["viewing"], first["networks"][1]["id"])
        self.assertEqual(len(cafe["devices"]), 9)
        self.assertTrue(all(d["away"] for d in cafe["devices"]) and cafe["events"] == [])
        self.assertEqual([d["kind"] for d in cafe["devices"] if d["name"] == "HG7"], ["router"])
        self.assertEqual(len(first["watched"]), 7)                        # home was not watched during the cafe visit and the trips
        self.assertEqual(sweep.snapshot("nowhere")["viewing"], first["networks"][0]["id"])


class Find(unittest.TestCase):
    def test_gone_and_back(self):
        state, seen, misses = {"gone": [], "back": []}, set(), {}
        targets = {"a": "192.168.1.2", "b": "192.168.1.3", "q": "192.168.1.4"}
        for replies in ({"a", "b"}, {"b"}, {"b"}, {"b"}, {"a", "b"}):         # "q" never answers: it can't count as gone
            scanner.note_round(state, targets, replies, seen, misses)
        self.assertEqual(state, {"gone": ["a"], "back": ["a"]})
        state, seen, misses = {"gone": [], "back": []}, set(), {}
        for replies in ({"a"}, set(), {"a"}):                                   # one missed answer is not enough
            scanner.note_round(state, targets, replies, seen, misses)
        self.assertEqual(state["gone"], [])

    def test_demo_plays_it_out_and_stopping_ends_it(self):
        sweep = Scanner(demo=True, store=Store(None))
        with no_sleep():
            sweep.run()
        with mock.patch.object(scanner, "FIND_EVERY", 0.01):
            sweep.find(True)
            self.assertEqual(sweep.snapshot()["find"]["watching"], 13)              # everyone but this computer and the router
            deadline = time.monotonic() + 5
            while not sweep.snapshot()["find"]["heard"] and time.monotonic() < deadline:
                time.sleep(0.02)
        found = sweep.snapshot()["find"]
        self.assertEqual((found["gone"], found["back"], found["heard"]), ([scanner.DEMO_FIND], [scanner.DEMO_FIND], [scanner.DEMO_FIND]))
        self.assertEqual(sweep.store.get(scanner.DEMO_FIND)["dhcp"], "Galaxy-Tab-S9")
        sweep.find(False)
        self.assertIsNone(sweep.snapshot()["find"])

    def test_scheduled_scans_wait_while_finding(self):
        sweep = Scanner(store=Store(None))
        sweep.store.settings["every"], sweep.scans = 60, 1
        sweep.finding, sweep.wake = {"over": False}, Wake()
        with mock.patch.object(scanner.time, "monotonic", return_value=1e9), mock.patch.object(sweep, "start") as start:
            with self.assertRaises(Wake.Stop):
                sweep.schedule()
        start.assert_not_called()


class Alerts(unittest.TestCase):
    def alerts(self, fresh, notify=True, demo=False, watch=(), network=True, server=False):
        store = Store(None)
        store.enter("other", support.NET, 0)                 # two networks, so each one's alert choice counts
        store.enter("first", support.NET, 0)
        store.networks["first"]["alerts"] = network
        store.settings["notify"] = notify
        store.devices = {"a": {"label": "TV"}, "b": {"label": "NAS"}, "c": {"label": "Sam's phone"}}
        for key in watch:
            store.devices[key]["watch"] = True
        sweep = Scanner(demo=demo, store=store, server=server, alerts=Channels(store, server=server))
        with mock.patch.object(alerting, "desktop_notify") as notify_mock:
            sweep.alerts.send(sweep._alert(fresh))
        return [call.args for call in notify_mock.call_args_list]

    def test_new_devices(self):
        self.assertEqual(self.alerts([[1, "a", "joined"]]), [("New device on your network", "TV")])
        self.assertEqual(self.alerts([[1, "a", "joined"], [1, "b", "joined"]]), [("2 new devices on your network", "TV, NAS")])

    def test_watched_devices_only(self):
        fresh = [[1, "c", "back"], [1, "b", "left"]]
        self.assertEqual(self.alerts(fresh, watch=["c"]), [("Sam's phone came online", "Sam's phone")])
        self.assertEqual(self.alerts([[1, "c", "left"]], watch=["c"]), [("Sam's phone went away", "Sam's phone")])
        self.assertEqual(self.alerts([[1, "c", "left"], [1, "a", "joined"]], watch=["c"]),       # one scan: one notice
                         [("2 alerts from your network", "New device: TV\nSam's phone went away")])

    def test_quiet_when_off_or_demo(self):
        self.assertEqual(self.alerts([[1, "a", "joined"]], notify=False), [])
        self.assertEqual(self.alerts([[1, "a", "joined"]], demo=True), [])
        self.assertEqual(self.alerts([[1, "a", "joined"]], network=False), [])   # this network's alerts are off
        self.assertEqual(self.alerts([[1, "a", "joined"], [1, "c", "left"]], watch=["c"], server=True), [])   # a server has no desktop

    def sent(self, fresh, network=True, demo=False, server=True, link="http://192.168.1.20:8765"):
        """What _alert hands to the alert channels (a fake sender with one channel)."""
        store = Store(None)
        store.enter("other", support.NET, 0)
        store.enter("first", support.NET, 0)
        store.networks["first"]["alerts"] = network
        store.devices = {"a": {"label": "TV", "ip": "192.168.1.5", "mac": "a", "vendor": "Sony"},
                         "c": {"label": "Sam's phone", "watch": True, "ip": "192.168.1.7"}}
        sender = mock.Mock()
        sender.channels.return_value = [{"id": "p1", "kind": "ntfy"}]
        sweep = Scanner(demo=demo, store=store, server=server, alerts=sender)
        sweep.addresses = [link]
        return sweep._alert(fresh)

    def test_channels_get_each_new_device_and_watched_ones(self):
        got = self.sent([[5, "a", "joined"], [6, "c", "left"], [7, "b", "left"]])
        self.assertEqual(got, [
            {"event": "joined", "time": 5, "link": "http://192.168.1.20:8765/#device=a", "rule": "new", "level": "normal",
             "device": {"key": "a", "name": "TV", "ip": "192.168.1.5", "mac": "a", "maker": "Sony", "kind": "tv"}},
            {"event": "left", "time": 6, "link": "http://192.168.1.20:8765/#device=c", "rule": "watch", "level": "normal",
             "device": {"key": "c", "name": "Sam's phone", "ip": "192.168.1.7", "mac": "", "maker": "", "kind": "phone"}}])

    def test_every_new_device_is_handed_over_none_cut(self):
        got = self.sent([[5, key, "joined"] for key in ("a", "c", "d", "e", "f")])      # alerts.plan makes them one message
        self.assertEqual([g["device"]["key"] for g in got], ["a", "c", "d", "e", "f"])

    def test_a_scan_hands_its_alerts_over_once_outside_the_lock(self):
        store, sender = Store(None), mock.Mock()
        sweep = Scanner(store=store, alerts=sender)
        sweep.addresses, sweep.address = [], "http://127.0.0.1:8765"
        held = []
        sender.send.side_effect = lambda alerts, link: held.append((sweep.lock.locked(), len(alerts), link))
        rounds = [[support.raw_device(mac="00:11:32:d4:90:6a")], [support.raw_device(mac="00:11:32:d4:90:6a"),
                  support.raw_device(mac="b0:a7:37:c1:08:5d", ip=PHONE), support.raw_device(mac="f6:1b:2c:9d:40:7e", ip=NAS)]]

        def scan():
            sweep.network = {"cidr": support.NET, "id": "home"}
            return rounds.pop(0)
        with mock.patch.object(sweep, "_scan", side_effect=scan), mock.patch.object(sweep, "plan_checks"):
            sweep.run()
            sweep.run()
        self.assertEqual(held, [(False, 2, "http://127.0.0.1:8765")])

    def test_channels_quiet_when_the_network_or_demo_says_so(self):
        self.assertEqual(self.sent([[5, "a", "joined"]], network=False), [])
        self.assertEqual(self.sent([[5, "a", "joined"]], demo=True), [])
        self.assertEqual(self.sent([[5, "a", "joined"]], link="")[0]["link"], "")     # no address known yet: no link

    def test_a_watched_phone_that_skips_a_scan_alerts_only_when_gone(self):
        store = Store(None)
        store.configure({"every": 300, "notify": True})
        sweep = Scanner(store=store)
        here = support.raw_device(mac="00:11:32:d4:90:6a")
        phone = support.raw_device(mac="f6:1b:2c:9d:40:7e", ip=PHONE, host="Sams-iPhone.local")
        rounds = [[here, phone], [here], [here]]

        def scan():
            sweep.network = {"cidr": support.NET, "id": "home"}
            return [dict(device) for device in rounds.pop(0)]
        told, shots = [], []
        sweep.alerts = Channels(store)
        with mock.patch.object(sweep, "_scan", side_effect=scan), mock.patch.object(sweep, "plan_checks"), \
                mock.patch.object(alerting, "desktop_notify", side_effect=lambda *a: told.append(a)):
            for n in range(3):
                with mock.patch.object(scanner.time, "time", return_value=1_000_000 + n * 300):
                    sweep.run()
                    shots.append(sweep.snapshot())
                if n == 0:
                    store.update("f6:1b:2c:9d:40:7e", {"watch": True})
                    self.assertEqual(told, [])
                if n == 1:
                    self.assertEqual(told, [])                                   # missing from one scan: no alert
        self.assertEqual([title for title, _ in told], ["Sams-iPhone went away"])
        missing = next(d for d in shots[1]["devices"] if d["key"] == "f6:1b:2c:9d:40:7e")
        self.assertEqual((missing["away"], missing["missing"], missing["responding"], missing["last_seen"]), (False, True, False, 1_000_000))
        gone = next(d for d in shots[2]["devices"] if d["key"] == "f6:1b:2c:9d:40:7e")
        self.assertEqual((gone["away"], gone["missing"]), (True, False))


class Rules(unittest.TestCase):
    """#42: which events send alerts (store.RULES), important devices, the internet and scan problems. Fake time: each
    scan is run() at the time given; the alert channels are a fake sender with one channel."""

    NAS_MAC, TV_MAC = "00:11:32:d4:90:6a", "b0:a7:37:c1:08:5d"

    def setUp(self):
        self.store = Store(None)
        self.store.configure({"every": 300, "internet": "1.1.1.1"})
        self.sender = mock.Mock()
        self.sender.channels.return_value = [{"id": "p1", "kind": "ntfy"}]
        self.sweep = Scanner(store=self.store, server=True, alerts=self.sender)
        self.sweep.addresses = ["http://192.168.1.20:8765"]
        self.problem, self.online = None, True
        quiet = mock.patch.object(self.sweep, "plan_checks")
        quiet.start()
        self.addCleanup(quiet.stop)

    def scan(self, at, *macs):
        """One scan at `at`: these devices answer (or self.problem stops it), the internet answers when self.online."""
        def fake():
            if self.problem:
                raise ScanError(self.problem)
            self.sweep.network = {"cidr": support.NET, "id": "home"}
            self.sweep.internet = {"online": self.online, "target": "1.1.1.1", "ms": 12.0 if self.online else None}
            return [support.raw_device(mac=mac, ip=f"192.168.1.{n + 10}", host=f"dev{n}.lan") for n, mac in enumerate(macs)]
        before = self.sender.send.call_count
        with mock.patch.object(self.sweep, "_scan", side_effect=fake), mock.patch.object(scanner.time, "time", return_value=at):
            self.sweep.run()
        return [a for call in self.sender.send.call_args_list[before:] for a in call.args[0]]

    def events(self, at, *macs):
        return [(a["event"], a["level"]) for a in self.scan(at, *macs)]

    def test_important_device_offline_after_its_time_then_back_with_how_long(self):
        t = 1_000_000
        self.scan(t, self.NAS_MAC, self.TV_MAC)
        self.store.update(self.NAS_MAC, {"important": 15})
        self.assertEqual(self.events(t + 600, self.TV_MAC), [])                  # 10 minutes: not yet
        offline = self.scan(t + 900, self.TV_MAC)
        self.assertEqual([(a["event"], a["level"], a["rule"], a["since"], a["device"]["key"]) for a in offline],
                         [("offline", "important", "important", t, self.NAS_MAC)])
        self.assertEqual(offline[0]["link"], "http://192.168.1.20:8765/#device=00:11:32:d4:90:6a")
        self.assertEqual(self.events(t + 1200, self.TV_MAC), [])                 # said once
        back = self.scan(t + 2400, self.NAS_MAC, self.TV_MAC)
        self.assertEqual([(a["event"], a["gone"]) for a in back], [("online", 2400)])

    def test_back_within_its_time_sends_nothing(self):
        t = 1_000_000
        self.scan(t, self.NAS_MAC, self.TV_MAC)
        self.store.update(self.NAS_MAC, {"important": 15})
        self.assertEqual(self.events(t + 600, self.TV_MAC) + self.events(t + 840, self.NAS_MAC, self.TV_MAC), [])

    def test_a_rule_turned_off_sends_nothing_and_no_old_news_later(self):
        t = 1_000_000
        self.scan(t, self.NAS_MAC)
        self.store.update(self.NAS_MAC, {"important": 5})
        self.store.configure({"rules": {"important": False}})
        self.assertEqual(self.events(t + 900), [])
        self.store.configure({"rules": {"important": True}})
        self.assertEqual(self.events(t + 1200), [])                              # it went offline while the rule was off
        self.assertEqual(self.events(t + 1500, self.NAS_MAC), [("online", "important")])

    def test_device_rules_follow_the_network_alert_choice(self):
        t = 1_000_000
        self.scan(t, self.NAS_MAC)
        self.store.update(self.NAS_MAC, {"important": 5})
        self.store.enter("cafe", support.NET, t)                                 # a second network, so each one's choice counts
        self.store.enter("home", support.NET, t)
        self.store.set_networks(["home"], {"alerts": False})
        self.assertEqual(self.events(t + 900), [])

    def test_internet_down_after_two_checks_and_back(self):
        t = 1_000_000
        self.scan(t, self.TV_MAC)
        self.online = False
        self.assertEqual(self.events(t + 300, self.TV_MAC), [])
        down = self.scan(t + 600, self.TV_MAC)
        self.assertEqual([(a["event"], a["level"], a["since"], a["target"]) for a in down], [("internet_down", "important", t + 300, "1.1.1.1")])
        self.assertEqual(self.events(t + 900, self.TV_MAC), [])
        self.online = True
        back = self.scan(t + 1200, self.TV_MAC)
        self.assertEqual([(a["event"], a["gone"]) for a in back], [("internet_back", 900)])
        self.online = False
        self.scan(t + 1500, self.TV_MAC)
        self.online = True                                                       # one miss, then an answer: nothing
        self.assertEqual(self.events(t + 1800, self.TV_MAC), [])

    def test_internet_rule_needs_the_check(self):
        t = 1_000_000
        self.store.configure({"internet": "off"})
        self.online = False
        for n in range(3):
            self.assertEqual(self.events(t + n * 300, self.TV_MAC), [])

    def test_three_failed_scans_then_scans_work_again(self):
        t = 1_000_000
        self.problem = "This computer isn't connected to a network."
        self.assertEqual(self.events(t) + self.events(t + 300), [])
        failing = self.scan(t + 600)
        self.assertEqual([(a["event"], a["level"], a["text"]) for a in failing],
                         [("scans_failing", "important", "This computer isn't connected to a network.")])
        self.assertEqual(self.events(t + 900), [])
        self.problem = None
        self.assertEqual([(a["event"], a["gone"]) for a in self.scan(t + 1200, self.TV_MAC)], [("scans_ok", 1200)])

    def test_scan_problems_are_off_by_default_on_a_desktop(self):
        sweep = Scanner(store=self.store, alerts=self.sender)
        with mock.patch.object(sweep, "_scan", side_effect=ScanError("No network.")):
            for _ in range(4):
                sweep.run()
        self.sender.send.assert_not_called()

    def test_new_and_watch_rules(self):
        t = 1_000_000
        self.scan(t, self.TV_MAC)
        self.store.configure({"rules": {"new": False}})
        self.assertEqual(self.events(t + 60, self.TV_MAC, self.NAS_MAC), [])
        self.store.configure({"rules": {"new": True, "address": True}})
        self.store.update(self.TV_MAC, {"known": True})
        moved = self.scan(t + 120, self.NAS_MAC, self.TV_MAC)                    # the TV now has the NAS's old address
        self.assertEqual([(a["event"], a["was"], a["device"]["ip"]) for a in moved], [("address", "192.168.1.10", "192.168.1.11")])

    def test_desktop_notices_follow_the_rules_too(self):
        t, told = 1_000_000, []
        store = Store(None)
        store.configure({"notify": True})
        sweep = Scanner(store=store, alerts=Channels(store))
        devices = [[self.NAS_MAC, self.TV_MAC], [self.TV_MAC]]

        def fake():
            sweep.network = {"cidr": support.NET, "id": "home"}
            return [support.raw_device(mac=mac, ip=f"192.168.1.{n + 10}", host=f"dev{n}.lan") for n, mac in enumerate(devices.pop(0))]
        with mock.patch.object(sweep, "_scan", side_effect=fake), mock.patch.object(sweep, "plan_checks"), \
                mock.patch.object(alerting, "desktop_notify", side_effect=lambda *a: told.append(a)):
            with mock.patch.object(scanner.time, "time", return_value=t):
                sweep.run()
            store.update(self.NAS_MAC, {"important": 5})
            with mock.patch.object(scanner.time, "time", return_value=t + 600):
                sweep.run()
        self.assertEqual(told[0][0], "dev0 is offline")
        self.assertTrue(told[0][1].startswith("Not seen since "))

    def test_new_version_alert(self):
        latest = {"version": "1.2.0", "level": "normal", "reason": ""}
        self.sweep.new_version(latest)
        self.sender.send.assert_not_called()                                     # the rule is off by default
        self.sweep.new_version(dict(latest, level="critical", reason="Fixes a security problem."))
        sent = self.sender.send.call_args[0][0][0]
        self.assertEqual((sent["event"], sent["level"], sent["rule"], sent["version"]), ("update", "important", None, "1.2.0"))
        self.store.configure({"rules": {"update": True}})
        self.sweep.new_version(latest)
        self.assertEqual(self.sender.send.call_args[0][0][0]["rule"], "update")


class Schedule(unittest.TestCase):
    def one_round(self, every, since):
        sweep = Scanner(store=Store(None))
        sweep.store.settings["every"] = every
        sweep.scans, sweep._done_at, sweep.wake = 1, time.monotonic() - since, Wake()
        with mock.patch.object(Scanner, "start") as start:
            with self.assertRaises(Wake.Stop):
                sweep.schedule()
        return start.called

    def test_scans_when_due_only(self):
        self.assertTrue(self.one_round(every=60, since=61))
        self.assertFalse(self.one_round(every=60, since=10))
        self.assertFalse(self.one_round(every=0, since=10_000))

    def test_waits_on_an_event_never_sleeps(self):
        sweep = Scanner(store=Store(None))
        sweep.wake = Wake(rounds=3)
        with mock.patch.object(scanner.time, "sleep", side_effect=AssertionError("slept")):
            with self.assertRaises(Wake.Stop):
                sweep.schedule()
        self.assertEqual(sweep.wake.waits, [scanner.ROUND_MOST] * 3)           # nothing due: one look a minute
        real = Scanner(store=Store(None)).wake                                   # a setting change ends the wait at once
        real.set()
        self.assertTrue(real.wait(2))

    def round_wait(self, every=0, since=0, alerts=False, second=15, **state):
        sweep = Scanner(store=Store(None), alerts=Channels(Store(None)) if alerts else None)
        sweep.store.settings["every"] = every
        sweep.scans, sweep._done_at = 1, time.monotonic() - since
        for name, value in state.items():
            setattr(sweep, name, value)
        with mock.patch.object(scanner.time, "localtime", return_value=time.struct_time((2026, 12, 14, 9, 30, second, 0, 348, 0))):
            return sweep.next_round()

    def test_sleeps_until_the_next_background_scan(self):
        self.assertAlmostEqual(self.round_wait(every=300, since=280), 20, delta=1)
        self.assertEqual(self.round_wait(every=300, since=100), scanner.ROUND_MOST)                # due later: one look a minute
        self.assertEqual(self.round_wait(every=300, since=400), 1.0)                 # due now: never a busy loop
        self.assertEqual(self.round_wait(every=300, since=400, scanning=True), scanner.ROUND_MOST)   # its end wakes it
        self.assertEqual(self.round_wait(every=300, since=400, paused=True), scanner.ROUND_MOST)
        self.assertEqual(self.round_wait(every=300, since=400, finding={"over": False}), scanner.ROUND_MOST)
        self.assertEqual(self.round_wait(every=300, since=400, scans=0), scanner.ROUND_MOST)      # the first scan wakes it

    def test_alerts_look_again_just_after_each_minute(self):
        self.assertEqual(self.round_wait(alerts=True, second=15), 45.5)
        self.assertEqual(self.round_wait(alerts=True, second=59), 1.5)
        self.assertAlmostEqual(self.round_wait(alerts=True, every=300, since=290), 10, delta=1)  # a scan due sooner

    def test_the_tray_question_waits_for_a_change(self):
        sweep = Scanner(store=Store(None))
        began = time.monotonic()
        self.assertEqual(sweep.tray_state(None, 5)["rev"], 0)                   # the first question: at once
        self.assertEqual(sweep.tray_state(0, 0.05)["rev"], 0)                   # no change: after the wait
        self.assertEqual(sweep.tray_state(3, 5)["rev"], 0)                      # another revision: at once
        self.assertLess(time.monotonic() - began, 2)
        threading.Timer(0.05, sweep.tray_changed).start()
        answer = sweep.tray_state(0, 5)                                         # a change ends the wait
        self.assertEqual((answer["rev"], answer["tray"]), (1, sweep.store.settings["tray"]))
        self.assertLess(time.monotonic() - began, 2)
        with mock.patch.object(scanner, "TRAY_WAIT_MOST", 0.05):
            self.assertEqual(sweep.tray_state(1, 3600)["rev"], 1)              # never longer than TRAY_WAIT_MOST
        self.assertLess(time.monotonic() - began, 2)

    def test_the_end_of_a_scan_or_find_it_wakes_the_schedule(self):
        sweep = Scanner(store=Store(None))
        with mock.patch.object(sweep, "_scan", side_effect=ScanError("No network")):
            sweep.run()
        self.assertTrue(sweep.wake.is_set())
        sweep.wake.clear()
        sweep.find(False)
        self.assertTrue(sweep.wake.is_set())

    def test_the_tick_ends_quiet_hours_with_background_scans_off(self):
        store = Store(None)
        store.configure({"notify": True, "quiet": {"on": True, "from": "23:00", "to": "07:00"}})
        channels = Channels(store)
        sweep = Scanner(store=store, alerts=channels)
        sweep.wake, told = Wake(rounds=2), []
        night, morning = support.local_epoch(2026, 12, 11, 2, 0), support.local_epoch(2026, 12, 11, 7, 0)
        alert = {"event": "offline", "time": night, "since": night - 900, "rule": "important", "level": "important",
                 "device": {"name": "NAS"}, "link": ""}
        with mock.patch.object(alerting, "desktop_notify", side_effect=lambda *a: told.append(a)):
            channels.send([alert], now=night)
            self.assertEqual(told, [])                                           # quiet hours: held
            clock = iter([morning - 60])                                         # the first round still in quiet hours
            with mock.patch.object(alerting.time, "time", side_effect=lambda: next(clock, morning)), \
                    mock.patch.object(Scanner, "start") as start, self.assertRaises(Wake.Stop):
                sweep.schedule()
        start.assert_not_called()                                                # background scans are off
        self.assertEqual([title for title, _ in told], ["1 alert during quiet hours"])


class Health(unittest.TestCase):
    """/healthz: (ok, why) from the scans, with monotonic ages so a clock change raises no false alarm."""

    def health(self, every=300, scans=1, since=0, error="", began=0, scanning=False, paused=False):
        sweep = Scanner(store=Store(None))
        sweep.store.settings["every"] = every
        now = time.monotonic()
        sweep.scans, sweep._done_at, sweep._began = scans, now - since, now - began
        sweep.error, sweep.scanning, sweep.paused = error, scanning, paused
        return sweep.health()

    def test_table(self):
        for case, options, expected in (
                ("first minutes, no scan yet", {"scans": 0, "began": 60}, (True, "")),
                ("fresh scan", {"since": 60}, (True, "")),
                ("15 minutes is the least", {"every": 60, "since": 600}, (True, "")),
                ("old scan", {"since": 17 * 60}, (False, "No scan for 17 minutes")),
                ("3 intervals of 15 minutes", {"every": 900, "since": 40 * 60}, (True, "")),
                ("3 intervals passed", {"every": 900, "since": 46 * 60}, (False, "No scan for 46 minutes")),
                ("no first scan for long", {"scans": 0, "began": 20 * 60, "scanning": True}, (False, "No scan for 20 minutes")),
                ("scanning now, recent", {"since": 5 * 60, "scanning": True}, (True, "")),
                ("failed scan", {"since": 10, "error": "No network."}, (False, "The last scan failed")),
                ("update on its way", {"since": 60 * 60, "paused": True}, (True, "")),
                ("background scans off", {"every": 0, "since": 86400}, (True, ""))):
            self.assertEqual(self.health(**options), expected, case)

    def test_a_find_it_watch_never_fails_it(self):
        sweep = Scanner(demo=True, store=Store(None))
        sweep.store.settings["every"] = 60
        with no_sleep():
            sweep.run()
        sweep.find(True)
        self.addCleanup(sweep.find, False)
        sweep._done_at = time.monotonic() - scanner.FIND_FOR      # scans wait the whole watch
        self.assertEqual(sweep.health(), (True, ""))


if __name__ == "__main__":
    unittest.main()
