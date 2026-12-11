# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""devices.py and vendors.py: what the page shows for a scan result, and the maker list."""

import io
import unittest
from unittest import mock

import support
from claritynet import devices, store, vendors
from claritynet.system import ScanError
from support import raw_device


def shown(rec=None, **fields):
    return devices.describe(raw_device(**fields), rec)


class Kinds(unittest.TestCase):
    def test_guesses_from_name_maker_and_ports(self):
        self.assertEqual(shown(host="Sams-iPhone.local")["kind"], "phone")
        self.assertEqual(shown(vendor="Synology Incorporated")["kind"], "computer")
        self.assertEqual(shown(host="roku-ultra.lan")["kind"], "tv")
        self.assertEqual(shown(vendor="Espressif")["kind"], "plug")
        self.assertEqual(shown(ports=[9100])["kind"], "printer")
        self.assertEqual(shown(ports=[62078])["kind"], "phone")
        self.assertEqual(shown(mac="f6:1b:2c:9d:40:7e")["kind"], "phone")     # made-up address
        self.assertEqual(shown()["kind"], "unknown")
        self.assertEqual(shown(model="Samsung Electronics UE55 TV")["kind"], "tv")         # the UPnP model counts too

    def test_router_and_this_computer(self):
        self.assertEqual(shown(gateway=True, host="Sams-iPhone.local")["kind"], "router")
        self.assertEqual(shown(**{"self": True})["kind"], "computer")

    def test_person_choice_wins_when_valid(self):
        self.assertEqual(shown({"kind": "tv"}, host="Sams-iPhone.local")["kind"], "tv")
        self.assertEqual(shown({"kind": "toaster"}, host="Sams-iPhone.local")["kind"], "phone")
        self.assertEqual(shown({"kind": "tv"})["kind_auto"], "unknown")


class Names(unittest.TestCase):
    def test_name_order(self):
        self.assertEqual(shown({"label": "Office NAS"}, host="nas.lan")["name"], "Office NAS")
        self.assertEqual(shown(host="nas.lan")["name"], "nas")
        self.assertEqual(shown({"host": "nas.local"})["name"], "nas")            # learned in an earlier scan
        self.assertEqual(shown(vendor="Brother Industries")["name"], "Brother Industries device")
        self.assertEqual(shown(gateway=True)["name"], "Router")
        self.assertEqual(shown()["name"], "Unnamed device")
        self.assertFalse(shown()["named"])

    def test_known_and_new(self):
        self.assertTrue(shown(gateway=True)["known"])
        self.assertTrue(shown({"known": True})["known"])
        self.assertTrue(shown({"new": True})["new"])
        self.assertFalse(shown({"new": True, "known": True})["new"])


class Links(unittest.TestCase):
    def test_link_guesses(self):
        self.assertEqual(shown(**{"self": True, "link": "cable"})["link"], "cable")    # detected
        self.assertEqual(shown(mac="f6:1b:2c:9d:40:7e")["link"], "wifi")              # private address
        self.assertEqual(shown(host="Sams-iPhone.local")["link"], "wifi")            # phones use Wi-Fi
        self.assertEqual(shown(vendor="Synology Incorporated")["link"], "")           # can't tell
        self.assertEqual(shown(gateway=True)["link"], "")

    def test_person_choice_wins(self):
        device = shown({"link": "cable"}, host="Sams-iPhone.local")
        self.assertEqual((device["link"], device["link_auto"], device["link_user"]), ("cable", "wifi", "cable"))
        self.assertEqual(shown({"link": "radio"}, host="Sams-iPhone.local")["link_user"], "")


class Details(unittest.TestCase):
    def test_services_and_web_page(self):
        device = shown(ports=[443, 631, 9100])
        self.assertEqual(device["services"], [{"label": "Secure web page", "port": 443, "url": "https://192.168.1.50/"},
                                              {"label": "Printing", "port": 631}])
        self.assertEqual(device["web"], "https://192.168.1.50/")
        more = shown(ports=[8123, 9100, 40000])                         # found by "Check more ports"; a backup may hold any port
        self.assertEqual(more["services"], [{"label": "Home Assistant", "port": 8123, "url": "http://192.168.1.50:8123/"},
                                            {"label": "Printing", "port": 9100}, {"label": "Port 40000", "port": 40000}])
        self.assertEqual(more["web"], "http://192.168.1.50:8123/")
        self.assertEqual(shown(ports=[80, 443])["web"], "http://192.168.1.50/")
        self.assertEqual(shown()["web"], "")

    def test_system_guess(self):
        self.assertEqual(devices.system_guess(64), "Apple, Android or Linux")
        self.assertEqual(devices.system_guess(128), "Windows")
        self.assertEqual(devices.system_guess(255), "Network or embedded gear")
        self.assertEqual(devices.system_guess(0), "")

    def test_remembered_fields_pass_through(self):
        rec = {"note": "Dad's laptop", "group": "Office", "watch": True, "first_seen": 1, "last_seen": 2,
               "history": [[1, 2.0]], "sessions": [[1, 2]]}
        device = shown(rec)
        self.assertEqual({k: device[k] for k in rec}, rec)
        self.assertEqual(device["key"], "00:11:32:d4:90:6a")
        self.assertEqual(shown(mac="")["key"], "192.168.1.50")                    # no hardware address: keyed by IP

    def test_away_device(self):
        away = devices.away_device({"ip": "192.168.1.88", "mac": "4e:11:9c:20:aa:01", "host": "Old-Laptop.local"})
        self.assertTrue(away["away"])
        self.assertFalse(away["responding"])
        self.assertEqual(devices.describe(away, {})["name"], "Old-Laptop")
        self.assertFalse(devices.describe(away, {})["missing"])

    def test_missing_device_is_listed_with_the_ones_here(self):
        rec = {"ip": "192.168.1.31", "mac": "f6:1b:2c:9d:40:7e", "missed": 1, "last_seen": 1_000_000}
        shown = devices.describe(devices.away_device(rec, True), rec)
        self.assertEqual((shown["away"], shown["missing"], shown["responding"], shown["last_seen"]), (False, True, False, 1_000_000))

    def test_name_and_system_given_when_joining(self):
        device = shown({"dhcp": "Galaxy-A54", "os": "Android 14"}, ttl=128)
        self.assertEqual((device["name"], device["system"], device["system_said"], device["kind"]),
                         ("Galaxy-A54", "Android 14", True, "phone"))
        self.assertEqual(shown({"dhcp": "x", "host": "nas.lan"})["name"], "nas")                 # a found name wins
        self.assertEqual((shown(ttl=128)["system"], shown(ttl=128)["system_said"]), ("Windows", False))

    def test_model_is_remembered(self):
        self.assertEqual(shown({"model": "Sonos One"})["model"], "Sonos One")
        self.assertEqual(shown({"model": "Sonos One"}, model="Sonos Five")["model"], "Sonos Five")
        self.assertEqual(devices.away_device({"model": "Roku Ultra"})["model"], "Roku Ultra")


class Vendors(unittest.TestCase):
    LIST = "# comment\n001BC5 Big Maker\n001BC50 Smaller Block\n001BC5012 Tiny Block\nB827EB Raspberry Pi Foundation\n"

    def setUp(self):
        saved = dict(vendors.VENDORS)
        self.addCleanup(lambda: (vendors.VENDORS.clear(), vendors.VENDORS.update(saved)))
        self.file = support.SANDBOX / f"mac-prefixes-{self.id()}.txt"           # one file per test
        patcher = mock.patch.object(vendors, "vendor_file", return_value=self.file)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_load_and_longest_prefix_wins(self):
        self.file.write_text(self.LIST, encoding="utf-8")
        self.assertEqual(vendors.load_vendors(), 4)
        self.assertEqual(vendors.vendor_of("00:1b:c5:01:23:45"), "Tiny Block")
        self.assertEqual(vendors.vendor_of("00:1b:c5:0f:00:00"), "Smaller Block")
        self.assertEqual(vendors.vendor_of("00:1b:c5:ff:00:00"), "Big Maker")
        self.assertEqual(vendors.vendor_of("b8:27:eb:01:02:03"), "Raspberry Pi Foundation")
        self.assertEqual(vendors.vendor_of("aa:bb:cc:dd:ee:ff"), "")
        self.assertEqual(vendors.vendor_of(""), "")

    def test_missing_file_means_no_makers(self):
        self.assertEqual(vendors.load_vendors(), 0)

    def test_download_saves_and_loads(self):
        data = ("B827EB Raspberry Pi Foundation\n" * 8000).encode()
        with mock.patch.object(vendors.urllib.request, "urlopen", return_value=io.BytesIO(data)):
            self.assertEqual(vendors.download_vendors(), 1)
        self.assertTrue(self.file.exists())

    def test_failed_download_falls_back_to_curl_then_explains(self):
        with mock.patch.object(vendors.urllib.request, "urlopen", side_effect=OSError("no certificates")), \
                mock.patch.object(vendors.subprocess, "run", return_value=mock.Mock(stdout=b"<html>error</html>")) as curl:
            with self.assertRaises(ScanError):
                vendors.download_vendors()
        self.assertEqual(curl.call_args[0][0][0], "curl")
        self.assertFalse(self.file.exists())

    def test_default_dir_per_os(self):
        for os_name, part in (("Windows", "localappdata"), ("Linux", "xdg_cache_home"), ("Darwin", "Caches")):
            with mock.patch.object(vendors, "SYSTEM", os_name):
                folder = vendors.default_dir()
            self.assertEqual(folder.name, "claritynet")
            self.assertIn(part, str(folder))


class DataFolder(unittest.TestCase):
    def test_data_dir_is_read_late(self):
        """--data is set after every module is imported: each file follows it, and None goes back to the usual folder."""
        before = vendors.cache_dir()
        self.addCleanup(vendors.set_data_dir, before)
        vendors.set_data_dir(support.SANDBOX / "other")
        self.assertEqual((vendors.cache_dir(), vendors.vendor_file()), (support.SANDBOX / "other", support.SANDBOX / "other" / "mac-prefixes.txt"))
        self.assertEqual(store.store_file(), support.SANDBOX / "other" / "devices.json")
        vendors.set_data_dir(None)
        self.assertEqual(vendors.cache_dir(), vendors.default_dir())


if __name__ == "__main__":
    unittest.main()
