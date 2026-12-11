# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""system.py: commands, parsers for every OS, the ARP table, gateways, link type and port knocks."""

import ipaddress
import os
import socket
import sys
import unittest
from unittest import mock

import support  # noqa: F401  (sandbox and path first)
from claritynet import system

IP = ipaddress.ip_address


class Run(unittest.TestCase):
    def test_output_and_exit_code(self):
        self.assertEqual(system.run([sys.executable, "-c", "print('hi')"]), (0, "hi\n"))

    def test_environment_reaches_the_command(self):
        env = dict(os.environ, CLARITYNET_TEST="yes")
        self.assertEqual(system.run([sys.executable, "-c", "import os; print(os.environ['CLARITYNET_TEST'])"], env=env)[1], "yes\n")

    def test_missing_command_and_timeout_are_quiet(self):
        self.assertEqual(system.run(["claritynet-no-such-command"]), (None, ""))
        self.assertEqual(system.run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.5), (None, ""))


class Owners(unittest.TestCase):
    """sudo claritynet --set-password (or --restore) in the Linux service's folder: the files stay the service's."""

    def owned(self, uid, folder_uid):
        folder = support.SANDBOX / f"owners-{self.id()}"
        folder.mkdir(parents=True, exist_ok=True)
        real_stat = os.stat
        with mock.patch.object(system.os, "geteuid", return_value=uid, create=True), \
                mock.patch.object(system.os, "chown", create=True) as chown, \
                mock.patch.object(system.os, "stat", lambda path: mock.Mock(st_uid=folder_uid, st_gid=folder_uid + 1)
                                  if str(path) == str(folder) else real_stat(path)):
            self.assertEqual(system.as_root(), uid == 0)
            system.owned_like_folder(folder / "auth.json.tmp")
        return chown

    def test_root_gives_the_file_to_the_folders_user(self):
        self.owned(0, 61234).assert_called_once_with(support.SANDBOX / f"owners-{self.id()}" / "auth.json.tmp", 61234, 61235)

    def test_otherwise_nothing_changes(self):
        self.owned(1000, 61234).assert_not_called()                 # not root: the file is this user's anyway
        self.owned(0, 0).assert_not_called()                        # root's own folder


class Addresses(unittest.TestCase):
    def test_mac_helpers(self):
        self.assertEqual(system.norm_mac("A4-83-E7-1-2-3"), "a4:83:e7:01:02:03")
        self.assertTrue(system.is_device_mac("a4:83:e7:01:02:03"))
        self.assertFalse(system.is_device_mac("ff:ff:ff:ff:ff:ff"))
        self.assertFalse(system.is_device_mac("00:00:00:00:00:00"))
        self.assertFalse(system.is_device_mac("01:00:5e:00:00:fb"))     # multicast
        self.assertTrue(system.is_private_mac("f6:1b:2c:9d:40:7e"))
        self.assertFalse(system.is_private_mac("a4:83:e7:01:02:03"))
        self.assertFalse(system.is_private_mac(""))

    def test_mask_to_prefix(self):
        self.assertEqual(system.mask_to_prefix("255.255.252.0"), 22)
        self.assertEqual(system.mask_to_prefix("255.255.255.0"), 24)

    def test_local_addresses(self):
        """Private IPv4 addresses only, the one in use first; no loopback (a Raspberry Pi's name gives 127.0.1.1),
        link-local or VPN range."""
        found = [(socket.AF_INET, 1, 6, "", (ip, 0)) for ip in ("172.17.0.1", "127.0.1.1", "169.254.3.4", "100.101.102.103", "10.0.0.9", "8.8.4.4")]
        with mock.patch.object(system.socket, "getaddrinfo", return_value=found), mock.patch.object(system, "local_ip", return_value="192.168.1.20"):
            self.assertEqual(system.local_addresses(), ["192.168.1.20", "10.0.0.9", "172.17.0.1"])
        with mock.patch.object(system.socket, "getaddrinfo", side_effect=socket.gaierror), mock.patch.object(system, "local_ip", return_value=None):
            self.assertEqual(system.local_addresses(), [])                       # offline, and the name doesn't resolve


class Online(unittest.TestCase):
    def test_parse_online(self):
        self.assertTrue(system.parse_online("LocalNetwork\nInternet\n"))                 # a VPN next to the Wi-Fi
        self.assertFalse(system.parse_online("NoTraffic\n"))
        self.assertTrue(system.parse_online("full\n"))
        self.assertFalse(system.parse_online("portal\n"))
        self.assertIsNone(system.parse_online("unknown\n"))
        self.assertIsNone(system.parse_online(""))

    def test_online_asks_the_system_and_sends_nothing(self):
        for os_name, program, said, expected in (("Windows", "powershell", (0, "Internet\n"), True),
                                                 ("Linux", "nmcli", (0, "limited\n"), False),
                                                 ("Linux", "nmcli", (None, ""), None)):         # no NetworkManager
            with mock.patch.object(system, "SYSTEM", os_name), mock.patch.object(system, "run", return_value=said) as run:
                self.assertEqual(system.online(), expected, os_name)
            self.assertEqual(run.call_args[0][0][0], program)
        with mock.patch.object(system, "SYSTEM", "Darwin"), mock.patch.object(system, "run") as run:
            self.assertIsNone(system.online())
        run.assert_not_called()


class Ping(unittest.TestCase):
    def test_windows(self):
        self.assertEqual(system.parse_ping(0, "Reply from 192.168.1.1: bytes=32 time<1ms TTL=64\n", "Windows"), (1.0, 64))
        self.assertEqual(system.parse_ping(0, "Antwort von 192.168.1.1: Bytes=32 Zeit=3ms TTL=128\n", "Windows"), (3.0, 128))
        self.assertIsNone(system.parse_ping(0, "Reply from 192.168.1.23: Destination host unreachable.", "Windows"))

    def test_linux_and_macos(self):
        self.assertEqual(system.parse_ping(0, "64 bytes from 192.168.1.1: icmp_seq=1 ttl=63 time=2.48 ms\n", "Linux"), (2.5, 63))
        self.assertEqual(system.parse_ping(0, "64 bytes from 192.168.1.1: icmp_seq=0 ttl=64 time=3,12 ms\n", "Linux"), (3.1, 64))
        self.assertEqual(system.parse_ping(0, "64 bytes from 192.168.1.1: icmp_seq=0 ttl=255 time=0.9 ms\n", "Darwin"), (0.9, 255))
        self.assertIsNone(system.parse_ping(1, "1 packets transmitted, 0 received", "Linux"))
        self.assertIsNone(system.parse_ping(None, "", "Linux"))           # ping missing or timed out


class Interfaces(unittest.TestCase):
    IPCONFIG = ("Ethernet adapter vEthernet (WSL):\n\n"
                "   Physical Address. . . . . . . . . : 00-15-5D-01-02-03\n"
                "   IPv4 Address. . . . . . . . . . . : 172.20.0.1(Preferred)\n"
                "   Subnet Mask . . . . . . . . . . . : 255.255.240.0\n\n"
                "Wireless LAN adapter Wi-Fi:\n\n"
                "   Physical Address. . . . . . . . . : A4-83-E7-3B-77-10\n"
                "   IPv4 Address. . . . . . . . . . . : 192.168.1.23(Preferred)\n"
                "   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n")

    def test_parse_ipconfig_picks_the_right_adapter(self):
        self.assertEqual(system.parse_ipconfig(self.IPCONFIG, "192.168.1.23"), (24, "a4:83:e7:3b:77:10", "Wireless LAN adapter Wi-Fi"))
        self.assertEqual(system.parse_ipconfig(self.IPCONFIG, "172.20.0.1")[0], 20)
        self.assertEqual(system.parse_ipconfig(self.IPCONFIG, "192.168.1.2"), (None, "", ""))

    def test_parse_ifconfig_macos_and_old_linux(self):
        mac = ("en0: flags=8863<UP,BROADCAST> mtu 1500\n\tether a4:83:e7:3b:77:10\n"
               "\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255\n")
        self.assertEqual(system.parse_ifconfig(mac, "192.168.1.23"), (24, "a4:83:e7:3b:77:10", "en0"))
        linux = ("wlan0     Link encap:Ethernet  HWaddr b8:27:eb:01:02:03\n"
                 "          inet addr:10.0.0.5  Bcast:10.0.0.255  Mask:255.255.255.0\n")
        self.assertEqual(system.parse_ifconfig(linux, "10.0.0.5"), (24, "b8:27:eb:01:02:03", "wlan0"))

    def test_interface_details_on_windows(self):
        with mock.patch.object(system, "SYSTEM", "Windows"), mock.patch.object(system, "run", return_value=(0, self.IPCONFIG)):
            self.assertEqual(system.interface_details("192.168.1.23"), (24, "a4:83:e7:3b:77:10", "Wireless LAN adapter Wi-Fi"))

    def test_linux_routes(self):
        table = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
                 "wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"
                 "wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n")
        if sys.byteorder != "little":
            self.skipTest("the sample table is written for little-endian machines")
        with mock.patch.object(system.Path, "read_text", return_value=table):
            self.assertEqual(system.linux_routes(), [("wlan0", IP("0.0.0.0"), IP("192.168.1.1"), IP("0.0.0.0")),
                                                     ("wlan0", IP("192.168.1.0"), IP("0.0.0.0"), IP("255.255.255.0"))])

    def test_link_type_from_names(self):
        with mock.patch.object(system, "SYSTEM", "Windows"):
            self.assertEqual(system.link_type("Wireless LAN adapter Wi-Fi"), "wifi")
            self.assertEqual(system.link_type("Drahtlos-LAN-Adapter WLAN"), "wifi")
            self.assertEqual(system.link_type("Ethernet adapter Ethernet"), "cable")
            self.assertEqual(system.link_type("Bluetooth Network Connection"), "")
            self.assertEqual(system.link_type(""), "")

    def test_link_type_on_linux_and_macos(self):
        with mock.patch.object(system, "SYSTEM", "Linux"), mock.patch.object(system.Path, "exists", return_value=True):
            self.assertEqual(system.link_type("wlp2s0"), "wifi")
        ports = "Hardware Port: Wi-Fi\nDevice: en0\nEthernet Address: a4:83:e7:3b:77:10\n\nHardware Port: Thunderbolt Ethernet\nDevice: en5\n"
        with mock.patch.object(system, "SYSTEM", "Darwin"), mock.patch.object(system, "run", return_value=(0, ports)):
            self.assertEqual(system.link_type("en0"), "wifi")
            self.assertEqual(system.link_type("en5"), "cable")


def routes(*rows):
    """linux_routes() rows from ("eth0", "172.17.0.0/16") networks, plus a default route on the first one."""
    out = [(rows[0][0], IP("0.0.0.0"), IP("10.0.0.1"), IP("0.0.0.0"))]
    for iface, net in rows:
        net = ipaddress.ip_network(net)
        out.append((iface, net.network_address, IP("0.0.0.0"), net.netmask))
    return out + [("lo", IP("127.0.0.0"), IP("0.0.0.0"), IP("255.0.0.0"))]


class Container(unittest.TestCase):
    def bridge(self, rows, inside=True, os_name="Linux"):
        with mock.patch.object(system, "SYSTEM", os_name), mock.patch.object(system, "in_container", return_value=inside), \
                mock.patch.object(system, "linux_routes", return_value=routes(*rows)):
            return system.in_docker_bridge()

    def test_docker_and_podman_bridges(self):
        for net in ("172.17.0.0/16", "172.18.0.0/16", "172.31.0.0/16", "192.168.32.0/20", "10.88.0.0/16"):
            self.assertTrue(self.bridge([("eth0", net)]), net)

    def test_host_network_sees_the_home_network(self):
        self.assertFalse(self.bridge([("wlan0", "192.168.1.0/24"), ("docker0", "172.17.0.0/16")]))
        self.assertFalse(self.bridge([("eth0", "192.168.1.0/24")]))         # Podman, host network, one card
        self.assertFalse(self.bridge([("eth0", "172.16.0.0/24")]))          # a router that uses 172.16.0.x
        self.assertFalse(self.bridge([("eth0", "172.16.0.0/16")]))          # Docker never hands this one out
        self.assertFalse(self.bridge([("eth0", "192.168.0.0/24")]))
        self.assertFalse(self.bridge([("eth0", "172.17.0.0/16"), ("eth0", "192.168.1.0/24")]))   # also a real network

    def test_only_inside_a_container_on_linux(self):
        self.assertFalse(self.bridge([("eth0", "172.17.0.0/16")], inside=False))
        self.assertFalse(self.bridge([("eth0", "172.17.0.0/16")], os_name="Windows"))

    def test_in_container_hints(self):
        with mock.patch.object(system.Path, "exists", return_value=True):
            self.assertTrue(system.in_container())                          # /.dockerenv
        with mock.patch.object(system.Path, "exists", return_value=False):
            for text, inside in (("0::/system.slice/docker-1f2e.scope\n", True), ("12:pids:/kubepods/pod1\n", True),
                                 ("0::/init.scope\n", False), ("0::/\n", False)):
                with mock.patch.object(system.Path, "read_text", return_value=text):
                    self.assertEqual(system.in_container(), inside, text)
            with mock.patch.object(system.Path, "read_text", side_effect=OSError):
                self.assertFalse(system.in_container())


class Neighbours(unittest.TestCase):
    def test_parse_arp_every_format(self):
        text = ("  192.168.1.1           00-04-0e-5a-1c-90     dynamic\n"
                "? (192.168.1.40) at 0:17:88:6b:e3:19 on en0 ifscope [ethernet]\n"
                "? (192.168.1.99) at (incomplete) on en0\n"
                "192.168.1.5      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0\n")
        self.assertEqual(system.parse_arp(text), {"192.168.1.1": "00:04:0e:5a:1c:90", "192.168.1.40": "00:17:88:6b:e3:19",
                                                  "192.168.1.5": "aa:bb:cc:dd:ee:ff"})

    def test_neighbours_keeps_only_real_devices_on_the_network(self):
        arp = ("  192.168.1.1     00-04-0e-5a-1c-90   dynamic\n"
               "  192.168.1.0     00-04-0e-5a-1c-91   dynamic\n"      # network address
               "  192.168.1.255   ff-ff-ff-ff-ff-ff   static\n"       # broadcast
               "  224.0.0.251     01-00-5e-00-00-fb   static\n"       # multicast
               "  10.0.0.7        00-11-22-33-44-55   dynamic\n"      # another network
               "  192.168.1.40    00-17-88-6b-e3-19   dynamic\n")
        with mock.patch.object(system, "SYSTEM", "Windows"), mock.patch.object(system, "run", return_value=(0, arp)):
            self.assertEqual(system.neighbours(ipaddress.ip_network("192.168.1.0/24")),
                             {"192.168.1.1": "00:04:0e:5a:1c:90", "192.168.1.40": "00:17:88:6b:e3:19"})

    def test_default_gateways_every_os(self):
        route = ("IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n"
                 "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.23     35\n")
        with mock.patch.object(system, "SYSTEM", "Windows"), mock.patch.object(system, "run", return_value=(0, route)):
            self.assertEqual(system.default_gateways(), ["192.168.1.1"])
        with mock.patch.object(system, "SYSTEM", "Darwin"), \
                mock.patch.object(system, "run", return_value=(0, "   route to: default\n    gateway: 10.0.0.1\n")):
            self.assertEqual(system.default_gateways(), ["10.0.0.1"])
        routes = [("wlan0", IP("0.0.0.0"), IP("192.168.1.1"), IP("0.0.0.0")), ("wlan0", IP("192.168.1.0"), IP("0.0.0.0"), IP("255.255.255.0"))]
        with mock.patch.object(system, "SYSTEM", "Linux"), mock.patch.object(system, "linux_routes", return_value=routes):
            self.assertEqual(system.default_gateways(), ["192.168.1.1"])


class Knock(unittest.TestCase):
    def test_open_port(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            state, took = system.knock("127.0.0.1", server.getsockname()[1])
        self.assertEqual(state, "open")
        self.assertGreaterEqual(took, 0)

    def test_closed_or_silent_port(self):
        state, _ = system.knock("127.0.0.1", support.free_port(), timeout=0.3)
        self.assertIn(state, ("closed", None))           # Windows may stay silent past the timeout

    def test_bad_address(self):
        self.assertEqual(system.knock("999.1.1.1", 80), (None, None))

    def test_nudge_never_raises(self):
        self.assertIsNone(system.nudge(["127.0.0.1", "not-an-address", "999.1.1.1"]))

    def test_worker_count(self):
        self.assertIn(system.worker_count(), (40, 96))



class LimitedData(unittest.TestCase):
    def test_windows_connection_cost(self):
        self.assertTrue(system.parse_cost("Fixed False False False"))
        self.assertTrue(system.parse_cost("Variable False False False"))
        self.assertTrue(system.parse_cost("Unrestricted True False False"))        # roaming
        self.assertTrue(system.parse_cost("Unrestricted False False True"))        # background data restricted
        self.assertFalse(system.parse_cost("Unrestricted False False False"))
        self.assertIsNone(system.parse_cost(""))

    def test_network_manager_metered(self):
        for text, answer in (("GENERAL.METERED:yes", True), ("GENERAL.METERED:yes (guessed)", True), ("GENERAL.METERED:no (guessed)", False),
                             ("GENERAL.METERED:unknown", None), ("", None)):
            self.assertEqual(system.parse_metered(text), answer, text)

    def test_the_answer_is_kept_ten_minutes(self):
        with mock.patch.dict(system._limited, at=None), mock.patch.object(system, "SYSTEM", "Windows"), \
                mock.patch.object(system, "run", return_value=(0, "Fixed False False False\n")) as ran, \
                mock.patch.object(system.time, "monotonic", side_effect=[100.0, 200.0, 800.0]):
            self.assertEqual(system.limited(), (True, "Windows"))
            self.assertEqual(system.limited(), (True, "Windows"))
            system.limited()
        self.assertEqual(ran.call_count, 2)

    def test_linux_asks_network_manager_about_the_default_route(self):
        routes = [("eth0", ipaddress.ip_address("192.168.1.0"), ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("255.255.255.0")),
                  ("wlan0", ipaddress.ip_address("0.0.0.0"), ipaddress.ip_address("192.168.1.1"), ipaddress.ip_address("0.0.0.0"))]
        with mock.patch.dict(system._limited, at=None), mock.patch.object(system, "SYSTEM", "Linux"), \
                mock.patch.object(system, "linux_routes", return_value=routes), \
                mock.patch.object(system, "run", return_value=(0, "GENERAL.METERED:yes (guessed)\n")) as ran:
            self.assertEqual(system.limited(), (True, "NetworkManager"))
        self.assertEqual(ran.call_args[0][0][-1], "wlan0")

    def test_macos_knows_an_iphone_hotspot(self):
        for ip, answer in (("172.20.10.3", True), ("192.168.1.9", None)):
            with mock.patch.dict(system._limited, at=None), mock.patch.object(system, "SYSTEM", "Darwin"), \
                    mock.patch.object(system, "local_ip", return_value=ip):
                self.assertEqual(system.limited()[0], answer)

if __name__ == "__main__":
    unittest.main()
