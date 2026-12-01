# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""names.py: DNS messages, multicast DNS, NetBIOS and UPnP names, the background lookups and short names."""

import http.server
import socket
import struct
import threading
import time
import unittest
from unittest import mock

import support
from claritynet import names
from support import dns_name, dns_reply


class Messages(unittest.TestCase):
    def test_question_and_reverse_name(self):
        self.assertEqual(names.dns_question("a.local"), b"\x01a\x05local\x00\x00\x0c\x00\x01")
        self.assertEqual(names.reverse_name("192.168.1.5"), "5.1.168.192.in-addr.arpa")

    def test_ptr_reply(self):
        reply = dns_reply(("23.1.168.192.in-addr.arpa", 12, dns_name("Sams-iPhone.local")))
        self.assertEqual(names.parse_ptr(reply), "Sams-iPhone.local")
        self.assertEqual(names.parse_ptr(dns_reply()), "")

    def test_txt_and_a_records(self):
        records = names.parse_records(dns_reply(("x._airplay._tcp.local", 16, b"\x06fn=Sam\x05model"),
                                                ("host.local", 1, socket.inet_aton("192.168.1.9"))))
        self.assertEqual(records, [(16, "x._airplay._tcp.local", {"fn": "Sam", "model": ""}), (1, "host.local", "192.168.1.9")])

    def test_compressed_names(self):
        message = b"\x00" * 12 + b"\x05local\x00" + b"\x03sam\xc0\x0c"
        self.assertEqual(names.dns_read_name(message, 19), ("sam.local", 25))

    def test_bad_messages_are_refused(self):
        with self.assertRaises(ValueError):
            names.dns_read_name(b"\xc0\x00", 0)                    # a pointer loop
        with self.assertRaises((ValueError, IndexError, struct.error)):
            names.parse_records(dns_reply(("a.local", 12, dns_name("b.local")))[:-5])


class Bonjour(unittest.TestCase):
    def srv(self, name, host):
        return (name, 33, b"\0" * 6 + dns_name(host))

    def names_of(self, sender, *answers):
        return names.bonjour_names([(sender, names.parse_records(dns_reply(*answers)))])

    def test_friendly_name_wins_over_host_name(self):
        self.assertEqual(self.names_of("192.168.1.31", ("Sams-iPhone.local", 1, socket.inet_aton("192.168.1.31")),
                                       self.srv("Sam's iPhone._device-info._tcp.local", "Sams-iPhone.local")),
                         {"192.168.1.31": "Sam's iPhone"})

    def test_cleans_airplay_and_linux_names(self):
        self.assertEqual(self.names_of("192.168.1.24", self.srv("A1B2C3D4E5F6@Kitchen._raop._tcp.local", "x.local")),
                         {"192.168.1.24": "Kitchen"})
        self.assertEqual(self.names_of("192.168.1.50", self.srv("nas [b8:27:eb:01:02:03]._workstation._tcp.local", "nas.local")),
                         {"192.168.1.50": "nas"})

    def test_better_service_and_txt_name_win(self):
        self.assertEqual(self.names_of("192.168.1.24",
                                       self.srv("Speaker._smb._tcp.local", "s.local"),
                                       self.srv("ignored._airplay._tcp.local", "s.local"),
                                       ("ignored._airplay._tcp.local", 16, b"\x0bfn=Bedroom")),
                         {"192.168.1.24": "Bedroom"})

    def test_reverse_and_address_records(self):
        self.assertEqual(self.names_of("192.168.1.5", ("5.1.168.192.in-addr.arpa", 12, dns_name("printer.local")),
                                       ("tv.local", 1, socket.inet_aton("192.168.1.6"))),
                         {"192.168.1.5": "printer", "192.168.1.6": "tv"})


class Lookups(unittest.TestCase):
    def test_reverse_dns(self):
        with mock.patch.object(names.socket, "gethostbyaddr", return_value=("nas.lan", [], [])):
            self.assertEqual(names.reverse_dns("192.168.1.50"), "nas.lan")
        with mock.patch.object(names.socket, "gethostbyaddr", return_value=("host.docker.internal", [], [])):
            self.assertEqual(names.reverse_dns("192.168.1.50"), "")
        with mock.patch.object(names.socket, "gethostbyaddr", side_effect=OSError):
            self.assertEqual(names.reverse_dns("192.168.1.50"), "")

    def test_mdns_name_asks_the_device(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
            device.bind(("127.0.0.1", 0))

            def answer():
                query, sender = device.recvfrom(512)
                if dns_name(names.reverse_name("127.0.0.1")) in query:
                    device.sendto(dns_reply(("1.0.0.127.in-addr.arpa", 12, dns_name("kitchen-tv.local"))), sender)
            threading.Thread(target=answer, daemon=True).start()
            self.assertEqual(names.mdns_name("127.0.0.1", port=device.getsockname()[1]), "kitchen-tv.local")

    def test_mdns_name_silence(self):
        self.assertEqual(names.mdns_name("127.0.0.1", port=support.free_port(), timeout=0.3), "")

    def test_background_lookups_respect_the_deadline_and_order(self):
        def slow(ip):
            time.sleep(3)
            return "late"
        lookups = names.NameLookups()
        lookups.bonjour["192.168.1.3"] = "Sam's iPhone"
        lookups.upnp.update({"192.168.1.3": {"name": "TV"}, "192.168.1.4": {"name": "Living Room TV"}, "192.168.1.6": {"model": "X1"}})
        with mock.patch.object(names, "reverse_dns", lambda ip: "dns-" + ip.rsplit(".", 1)[1]), \
                mock.patch.object(names, "netbios_name", lambda ip: "NAS-BOX" if ip.endswith(".5") else ""), \
                mock.patch.object(names, "mdns_name", lambda ip: "mdns-name" if ip.endswith(".2") else slow(ip)):
            lookups.start(["192.168.1.2", "192.168.1.3", "192.168.1.4", "192.168.1.5"])
            began = time.monotonic()
            found = lookups.wait(0.5)
        self.assertLess(time.monotonic() - began, 1.5)
        self.assertEqual(found, {"192.168.1.2": "mdns-name", "192.168.1.3": "Sam's iPhone", "192.168.1.4": "Living Room TV",
                                 "192.168.1.5": "NAS-BOX", "192.168.1.6": ""})

    def test_short_name(self):
        self.assertEqual(names.short_name("Sams-iPhone.local."), "Sams-iPhone")
        self.assertEqual(names.short_name("Sam's iPhone"), "Sam's iPhone")
        self.assertEqual(names.short_name("192-168-1-5.lan"), "")
        self.assertEqual(names.short_name("_printer._tcp.local"), "printer")
        self.assertEqual(names.short_name(""), "")


def nbstat_reply(*entries):
    """A NetBIOS status reply listing (name, type, flags) entries."""
    listed = b"".join(name.ljust(15).encode() + bytes([kind]) + flags.to_bytes(2, "big") for name, kind, flags in entries)
    header = b"\x12\x34\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" + b"\x20" + b"A" * 32 + b"\x00\x00\x21\x00\x01" + b"\x00" * 6
    return header + bytes([len(entries)]) + listed


DESCRIPTION = (b"<?xml version='1.0'?><root><device><friendlyName>DESKTOP-7: sam@example.com</friendlyName>"
               b"<manufacturer>Samsung Electronics</manufacturer><modelName>QE55 &amp; more</modelName></device></root>")


class Description(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = DESCRIPTION if self.path == "/desc.xml" else b""
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def dhcp_request(mac, *options, op=1):
    """A DHCP message from `mac` holding the given (code, value) options."""
    body = bytes([op, 1, 6, 0]) + b"\x00" * 24 + bytes.fromhex(mac.replace(":", "")) + b"\x00" * 202 + names.DHCP_COOKIE
    return body + b"".join(bytes([code, len(value)]) + value for code, value in options) + b"\x00\xff"


class Dhcp(unittest.TestCase):
    PHONE = "f6:1b:2c:9d:40:7e"

    def test_request_gives_name_and_system(self):
        packet = dhcp_request(self.PHONE, (53, b"\x03"), (12, b"Galaxy-A54"), (60, b"android-dhcp-14"))
        self.assertEqual(names.parse_dhcp(packet), (self.PHONE, "Galaxy-A54", "Android 14"))
        self.assertEqual(names.parse_dhcp(dhcp_request(self.PHONE, (12, b"x"), op=2)), None)          # a server's answer
        self.assertEqual(names.parse_dhcp(dhcp_request("ff:ff:ff:ff:ff:ff", (12, b"x"))), None)
        self.assertEqual(names.parse_dhcp(packet[:239]), None)
        self.assertEqual(names.parse_dhcp(dhcp_request(self.PHONE, (12, b"  Living   room  "))), (self.PHONE, "Living room", ""))

    def test_systems(self):
        self.assertEqual([names.dhcp_system(tag) for tag in ("android-dhcp-17", "MSFT 5.0", "dhcpcd-9.4.1:Linux", "udhcp 1.36", "?")],
                         ["Android 17", "Windows", "Linux", "Linux", ""])

    def test_listener_hands_on_what_it_hears(self):
        heard, got = [], threading.Event()

        def on_heard(*fields):
            heard.append(fields)
            got.set()
        port = support.free_port()
        self.assertTrue(names.DhcpListener(on_heard, port=port).start())
        self.assertFalse(names.DhcpListener(on_heard, port=port).start())                # the port is taken now
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as phone:
            phone.sendto(dhcp_request(self.PHONE, (60, b"")), ("127.0.0.1", port))          # says nothing useful
            phone.sendto(dhcp_request(self.PHONE, (12, b"Galaxy-A54")), ("127.0.0.1", port))
            self.assertTrue(got.wait(2))
        self.assertEqual(heard, [(self.PHONE, "Galaxy-A54", "")])


class NetbiosAndUpnp(unittest.TestCase):
    def test_nbstat_reply(self):
        reply = nbstat_reply(("WORKGROUP", 0, 0x8400), ("NAS-BOX", 0x20, 0x0400), ("NAS-BOX", 0, 0x0400))
        self.assertEqual(names.parse_nbstat(reply), "NAS-BOX")             # the group and the file-sharing entry are skipped
        self.assertEqual(names.parse_nbstat(reply[:40]), "")
        self.assertEqual(names.parse_nbstat(b"\x00\x00\x00" + reply[3:]), "")   # a question, not a reply

    def test_netbios_name_asks_the_device(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
            device.bind(("127.0.0.1", 0))

            def answer():
                query, sender = device.recvfrom(512)
                if query[2:] == names.NBSTAT:
                    device.sendto(nbstat_reply(("PRINTER-2", 0, 0x0400)), sender)
            threading.Thread(target=answer, daemon=True).start()
            self.assertEqual(names.netbios_name("127.0.0.1", port=device.getsockname()[1]), "PRINTER-2")
        self.assertEqual(names.netbios_name("127.0.0.1", port=support.free_port(), timeout=0.3), "")

    def test_ssdp_keeps_pages_on_the_device_itself(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as device:
            device.bind(("127.0.0.1", 0))

            def answer():
                for _ in range(2):                # the network-wide question and the one sent to this address
                    query, sender = device.recvfrom(512)
                    if query == names.M_SEARCH:
                        device.sendto(b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.9/evil.xml\r\n\r\n", sender)
                        device.sendto(b"HTTP/1.1 200 OK\r\nLocation: http://127.0.0.1:49152/desc.xml\r\n"
                                      b"ST: upnp:rootdevice\r\n\r\n", sender)
            threading.Thread(target=answer, daemon=True).start()
            with mock.patch.object(names, "SSDP_GROUP", device.getsockname()):
                began = time.monotonic()
                found = names.ssdp_locations(["127.0.0.1"], seconds=0.6)
        self.assertEqual(found, {"127.0.0.1": (49152, "/desc.xml")})
        self.assertLess(time.monotonic() - began, 1.5)

    def test_upnp_description(self):
        server = http.server.HTTPServer(("127.0.0.1", 0), Description)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            # The account after the colon is dropped; the maker joins a model name that lacks it.
            self.assertEqual(names.upnp_description("127.0.0.1", port, "/desc.xml"),
                             {"name": "DESKTOP-7", "model": "Samsung Electronics QE55 & more"})
            self.assertEqual(names.upnp_description("127.0.0.1", port, "/missing.xml"), {})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(names.upnp_description("127.0.0.1", support.free_port(), "/", timeout=0.3), {})

    def test_upnp_browse_reads_every_page(self):
        pages = {"192.168.1.7": (80, "/a.xml"), "192.168.1.8": (8080, "/b.xml")}
        answers = {"192.168.1.7": {"name": "Kitchen speaker", "model": "Sonos One"}, "192.168.1.8": {}}

        def describe(ip, port, path):
            return answers[ip]
        with mock.patch.object(names, "ssdp_locations", return_value=pages), \
                mock.patch.object(names, "upnp_description", describe):
            self.assertEqual(names.upnp_browse(list(pages)), {"192.168.1.7": {"name": "Kitchen speaker", "model": "Sonos One"}})
        with mock.patch.object(names, "ssdp_locations", return_value={}):
            self.assertEqual(names.upnp_browse(["192.168.1.7"]), {})


if __name__ == "__main__":
    unittest.main()
