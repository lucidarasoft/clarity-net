# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""mqtt.py: MQTT 3.1.1 packets byte by byte, the discovery messages Home Assistant reads, the settings check, and the
client thread (last will, states, removal, reconnect, stop) against a fake broker on 127.0.0.1, never a real one."""

import json
import socket
import socketserver
import ssl
import struct
import threading
import unittest
from pathlib import Path
from unittest import mock

import support
from claritynet import mqtt
from claritynet.alerts import Invalid, Secrets
from claritynet.mqtt import Link, Mqtt, MqttError
from claritynet.store import Store

TLS = Path(__file__).with_name("tls")
PHONE, NAS = "f6:1b:2c:9d:40:7e", "00:11:32:d4:90:6a"


def device(mac, name="Phone", watch=True, away=False, missing=False, new=False, vendor=""):
    return {"mac": mac, "name": name, "vendor": vendor, "watch": watch, "away": away, "missing": missing, "new": new}


def shot(*devices, internet="", ms=None):
    """The parts of Scanner.snapshot() that mqtt.facts reads."""
    return {"devices": list(devices), "internet": {"ms": ms}, "settings": {"internet": internet}, "version": "1.1.0"}


def split_publish(flags, body):
    """(topic, payload, qos, retain) of a PUBLISH body."""
    size = struct.unpack("!H", body[:2])[0]
    topic, rest, qos = body[2:2 + size].decode("utf-8"), body[2 + size:], flags >> 1 & 3
    return topic, rest[2:] if qos else rest, qos, bool(flags & 1)


class Broker(socketserver.ThreadingTCPServer):
    """A fake MQTT broker on 127.0.0.1: answers CONNACK (with `code`), PUBACK and PINGRESP, and records every packet as
    (packet type, flags, body, raw bytes). `drop` closes the connection after that many PUBLISH packets (once). With
    `context` it speaks TLS."""
    daemon_threads = allow_reuse_address = True
    idle = 10                                     # seconds a connection may send nothing

    def __init__(self, code=0, context=None):
        self.code, self.context, self.drop, self.packets, self.cond = code, context, None, [], threading.Condition()
        super().__init__(("127.0.0.1", 0), BrokerHandler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    @property
    def port(self):
        return self.server_address[1]

    def got(self, item):
        with self.cond:
            self.packets.append(item)
            self.cond.notify_all()

    def wait(self, check, timeout=20):            # long: under a busy full test run the service thread can lag
        with self.cond:
            return self.cond.wait_for(lambda: check(self), timeout)

    def published(self):
        return [split_publish(flags, body) for kind, flags, body, _ in list(self.packets) if kind == 3]

    def holds(self):
        """What a real broker would keep: the last retained payload of each topic (an empty one removes it)."""
        kept = {}
        for topic, payload, _, retain in self.published():
            if retain and payload:
                kept[topic] = payload
            elif retain:
                kept.pop(topic, None)
        return kept

    def kinds(self):
        return [kind for kind, *_ in list(self.packets)]

    def stop(self):
        self.shutdown()
        self.server_close()


class BrokerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        broker, sock = self.server, self.request
        if broker.context:
            try:
                sock = broker.context.wrap_socket(sock, server_side=True)
            except (ssl.SSLError, OSError):
                return
        sock.settimeout(broker.idle)
        try:
            while True:
                head = self.exact(sock, 1)
                if not head:
                    return
                size, shift, raw = 0, 0, head
                while True:
                    byte = self.exact(sock, 1)
                    raw += byte
                    size |= (byte[0] & 0x7F) << shift
                    shift += 7
                    if not byte[0] & 0x80:
                        break
                body = self.exact(sock, size) if size else b""
                kind, flags = head[0] >> 4, head[0] & 0x0F
                broker.got((kind, flags, body, raw + body))
                if kind == 1:
                    sock.sendall(bytes([0x20, 2, 0, broker.code]))
                    if broker.code:
                        return
                elif kind == 3:
                    if flags & 0x06:
                        topic = struct.unpack("!H", body[:2])[0]
                        sock.sendall(b"\x40\x02" + body[2 + topic:4 + topic])
                    if broker.drop and sum(k == 3 for k in broker.kinds()) >= broker.drop:
                        broker.drop = None
                        return                    # the connection breaks
                elif kind == 12:
                    sock.sendall(b"\xd0\x00")
                elif kind == 14:
                    return
        except OSError:
            return

    @staticmethod
    def exact(sock, size):
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data


class Packets(unittest.TestCase):
    """The bytes, checked against the MQTT 3.1.1 standard (sections 2.2.3, 3.1, 3.3, 3.12, 3.14)."""

    def test_remaining_length(self):
        for size, raw in ((0, b"\x00"), (127, b"\x7f"), (128, b"\x80\x01"), (16383, b"\xff\x7f"), (16384, b"\x80\x80\x01"),
                          (2097151, b"\xff\xff\x7f"), (268435455, b"\xff\xff\xff\x7f")):
            self.assertEqual(mqtt.remaining(size), raw, size)

    def test_connect_with_user_password_and_last_will(self):
        raw = mqtt.connect_packet("cn", "u", "pw", ("s/t", b"off"))
        body = (b"\x00\x04MQTT\x04" + bytes([0x80 | 0x40 | 0x20 | 0x08 | 0x04 | 0x02]) + b"\x00\x3c"   # flags, keep-alive 60
                + b"\x00\x02cn" + b"\x00\x03s/t" + b"\x00\x03off" + b"\x00\x01u" + b"\x00\x02pw")
        self.assertEqual(raw, b"\x10" + bytes([len(body)]) + body)

    def test_connect_plain_and_a_password_needs_a_user(self):
        self.assertEqual(mqtt.connect_packet("cn"), b"\x10\x0e\x00\x04MQTT\x04\x02\x00\x3c\x00\x02cn")
        self.assertEqual(mqtt.connect_packet("cn", "", "pw"), mqtt.connect_packet("cn"))

    def test_publish_qos_0_and_1(self):
        self.assertEqual(mqtt.publish_packet("a/b", b"on"), b"\x31\x07\x00\x03a/bon")                  # retained, QoS 0
        self.assertEqual(mqtt.publish_packet("a/b", b"on", 1, pid=258), b"\x33\x09\x00\x03a/b\x01\x02on")
        self.assertEqual(mqtt.publish_packet("a/b", b"", retain=False), b"\x30\x05\x00\x03a/b")
        self.assertEqual(mqtt.packet(mqtt.PINGREQ), b"\xc0\x00")
        self.assertEqual(mqtt.packet(mqtt.DISCONNECT), b"\xe0\x00")

    def test_utf8_lengths_count_bytes(self):
        self.assertEqual(mqtt.field("Sam’s 📱"), b"\x00\x0c" + "Sam’s 📱".encode("utf-8"))


class Discovery(unittest.TestCase):
    """What Home Assistant reads: retained discovery configs, then states."""

    def test_facts(self):
        known = mqtt.facts(shot(device(PHONE, missing=True), device(NAS, away=True, vendor="Synology"), device("", name="No MAC"),
                                device("00:11:22:33:44:55", watch=False, new=True)), "http://192.168.1.20:8765")
        self.assertEqual(known["devices"], [{"mac": NAS, "name": "Phone", "maker": "Synology", "home": False},
                                            {"mac": PHONE, "name": "Phone", "maker": "", "home": True}])   # missing: still home
        self.assertEqual((known["online"], known["new"], known["internet"], known["link"]), (2, 1, None, "http://192.168.1.20:8765"))
        self.assertIs(mqtt.facts(shot(internet="1.1.1.1", ms=12.5))["internet"], True)
        self.assertIs(mqtt.facts(shot(internet="1.1.1.1"))["internet"], False)
        self.assertEqual(mqtt.facts(shot(), "homeassistant://x")["link"], "")

    def test_device_tracker_discovery_byte_by_byte(self):
        name = 'Sam\'s "new" 📱'
        out = mqtt.messages(mqtt.facts(shot(device(PHONE, name=name, vendor="Apple"))), "homeassistant")
        topic = "homeassistant/device_tracker/claritynet_f61b2c9d407e/config"
        self.assertEqual(list(out)[:2], ["claritynet/status", topic])
        self.assertEqual(out["claritynet/status"], (b"online", 1))
        payload, qos = out[topic]
        self.assertEqual(qos, 1)
        self.assertEqual(payload, ('{"unique_id":"claritynet_f61b2c9d407e","name":null,"state_topic":"claritynet/device/f61b2c9d407e",'
                                   '"payload_home":"home","payload_not_home":"not_home","source_type":"router",'
                                   '"availability_topic":"claritynet/status","device":{"identifiers":["claritynet_f61b2c9d407e"],'
                                   '"connections":[["mac","f6:1b:2c:9d:40:7e"]],"name":"Sam\'s \\"new\\" 📱","manufacturer":"Apple",'
                                   '"via_device":"claritynet"}}').encode("utf-8"))
        self.assertEqual(json.loads(payload)["device"]["name"], name)
        self.assertEqual(out["claritynet/device/f61b2c9d407e"], (b"home", 0))

    def test_sensors_and_internet(self):
        out = mqtt.messages(mqtt.facts(shot(device(PHONE, away=True), internet="1.1.1.1", ms=9.0), "http://h:8765"), "ha")
        online = json.loads(out["ha/sensor/claritynet/devices_online/config"][0])
        self.assertEqual(online["state_topic"], "claritynet/devices_online")
        self.assertEqual(online["device"], {"identifiers": ["claritynet"], "name": "ClarityNet", "manufacturer": "LucidaraSoft",
                                            "model": "ClarityNet", "sw_version": "1.1.0", "configuration_url": "http://h:8765"})
        self.assertEqual(json.loads(out["ha/binary_sensor/claritynet/internet/config"][0])["device_class"], "connectivity")
        self.assertEqual([out[t] for t in ("claritynet/devices_online", "claritynet/new_devices", "claritynet/internet",
                                           "claritynet/device/f61b2c9d407e")], [(b"0", 0), (b"0", 0), (b"ON", 0), (b"not_home", 0)])
        self.assertNotIn("ha/binary_sensor/claritynet/internet/config", mqtt.messages(mqtt.facts(shot()), "ha"))   # check off


class Settings(unittest.TestCase):
    """The form's values: checked, the password kept apart and never shown."""

    def setUp(self):
        self.store = Store(support.SANDBOX / f"{self.id()}.json")
        self.secrets = Secrets(support.SANDBOX / f"{self.id()}-secrets.json")
        self.service = Mqtt(self.store, self.secrets)

    def wrong(self, field, **sent):
        with self.assertRaises(Invalid) as caught:
            self.service.act({"action": "save", "mqtt": sent})
        self.assertEqual(caught.exception.field, field, sent)

    def test_checks(self):
        self.wrong("host", on=True)
        self.wrong("host", host="mqtt://192.168.1.10")
        self.wrong("host", host="192.168.1.10:1883")
        self.wrong("port", host="h", port=0)
        self.wrong("user", host="h", password="secret")
        self.wrong("prefix", host="h", prefix="home/#")
        self.wrong("prefix", host="h", prefix="/ha")
        self.wrong("user", host="h", user="a\nb")
        for sent in ({"host": "h", "port": True}, {"host": 5}, {"tls": "yes"}, {"password": None}):
            with self.assertRaises(ValueError, msg=sent):
                self.service.act({"action": "save", "mqtt": sent})
        for data in ({"action": "nope", "mqtt": {}}, {"action": "save"}):
            with self.assertRaises(ValueError):
                self.service.act(data)

    def test_save_keeps_the_password_apart(self):
        self.service.act({"action": "save", "mqtt": {"on": True, "host": "fd00::5", "port": 8883, "tls": True, "user": "ha", "password": "s3cret pass"}})
        self.assertEqual(self.store.settings["mqtt"], {"on": True, "host": "fd00::5", "port": 8883, "user": "ha", "tls": True, "prefix": "homeassistant"})
        state = self.service.state()
        self.assertEqual((state["password"], state["status"]["state"]), ("••••", "connecting"))
        self.store.flush()
        self.assertNotIn("s3cret", self.store.path.read_text(encoding="utf-8"))
        self.assertIn("s3cret pass", self.secrets.path.read_text(encoding="utf-8"))
        self.service.act({"action": "save", "mqtt": {"user": "other"}})                       # not sent: kept
        self.assertEqual(self.service.password(), "s3cret pass")
        self.service.act({"action": "save", "mqtt": {"user": ""}})                            # no user: its password goes
        self.assertEqual((self.service.password(), self.service.state()["password"]), ("", ""))

    def test_a_broken_file_gives_the_defaults(self):
        path = support.SANDBOX / f"{self.id()}-file.json"
        path.write_text(json.dumps({"settings": {"mqtt": {"on": "yes", "host": "h", "port": "1883"}}}), encoding="utf-8")
        self.assertEqual(Store(path).load().settings["mqtt"], {"on": False, "host": "h", "port": 1883, "user": "", "tls": False, "prefix": "homeassistant"})


class Connection(unittest.TestCase):
    """One connection, against the fake broker."""

    def broker(self, **options):
        broker = Broker(**options)
        self.addCleanup(broker.stop)
        return broker

    def config(self, port, **fields):
        return dict({"on": True, "host": "127.0.0.1", "port": port, "user": "", "tls": False, "prefix": "homeassistant"}, **fields)

    def test_connect_publish_ping(self):
        broker = self.broker()
        link = Link(self.config(broker.port, user="ha"), "pw", "cn", will=("claritynet/status", b"offline"))
        link.publish("a", b"1", 1)
        link.publish("b", b"2", 0)
        link.ping()
        link.disconnect()
        link.close()
        self.assertTrue(broker.wait(lambda b: b.kinds() == [1, 3, 3, 12, 14]))
        self.assertEqual(broker.packets[0][3], mqtt.connect_packet("cn", "ha", "pw", ("claritynet/status", b"offline")))
        self.assertEqual(broker.published(), [("a", b"1", 1, True), ("b", b"2", 0, True)])

    def test_refused_and_unreachable(self):
        broker = self.broker(code=4)
        with self.assertRaisesRegex(MqttError, "refused the user or password"):
            Link(self.config(broker.port, user="ha"), "wrong", "cn")
        with mock.patch.object(mqtt.socket, "create_connection", side_effect=ConnectionRefusedError):   # Windows takes 2 s to say so
            with self.assertRaisesRegex(MqttError, "Can't reach broker: nothing answers on 127.0.0.1 port 1883."):
                Link(self.config(1883), "", "cn")
        with mock.patch.object(mqtt.socket, "create_connection", side_effect=socket.gaierror):
            with self.assertRaisesRegex(MqttError, "Can't reach broker: no device is called 127.0.0.1."):
                Link(self.config(1883), "", "cn")

    def test_tls_checks_the_certificate(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS / "a-cert.pem", TLS / "a-key.pem")
        broker = self.broker(context=context)
        with self.assertRaisesRegex(MqttError, "has a certificate this computer doesn't trust"):
            Link(self.config(broker.port, tls=True), "", "cn")
        plain = self.broker()
        with mock.patch.object(mqtt, "TIMEOUT", 0.5), self.assertRaisesRegex(MqttError, "No secure connection with 127.0.0.1"):
            Link(self.config(plain.port, tls=True), "", "cn")

    def test_test_button(self):
        broker = self.broker()
        service = Mqtt(Store(None), Secrets(None))
        self.assertEqual(service.act({"action": "test", "mqtt": {"host": "127.0.0.1", "port": broker.port}}),
                         {"ok": True, "text": "Connected to 127.0.0.1."})
        self.assertTrue(broker.wait(lambda b: b.kinds() == [1, 14]))                    # nothing published, a clean goodbye
        refused = self.broker(code=5)
        self.assertEqual(service.act({"action": "test", "mqtt": {"host": "127.0.0.1", "port": refused.port}})["ok"], False)
        self.assertEqual(service.config()["host"], "")                                  # a test saves nothing


class Service(unittest.TestCase):
    """The thread: last will, retained discovery and states, removal, reconnect with the current states, stop."""

    def setUp(self):
        for patcher in (mock.patch.object(mqtt, "FIRST_WAIT", 0.05), mock.patch.object(mqtt, "log")):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.broker = Broker()
        self.addCleanup(self.broker.stop)
        self.service = Mqtt(Store(None), Secrets(None))
        self.addCleanup(self.service.stop)
        said = self.service.say

        def say_and_wake(*args, **options):                                              # a status change wakes broker.wait
            said(*args, **options)
            with self.broker.cond:
                self.broker.cond.notify_all()
        self.service.say = say_and_wake

    def turn_on(self):
        self.service.act({"action": "save", "mqtt": {"on": True, "host": "127.0.0.1", "port": self.broker.port}})

    def holds(self, topic, payload):
        return self.broker.wait(lambda b: b.holds().get(topic) == payload)

    TRACKER = "homeassistant/device_tracker/claritynet_f61b2c9d407e/config"
    STATE = "claritynet/device/f61b2c9d407e"

    def test_states_follow_the_scans_and_unwatching_removes(self):
        self.turn_on()
        self.service.start()
        self.assertTrue(self.broker.wait(lambda b: 1 in b.kinds()))
        connect = self.broker.packets[0][3]
        self.assertIn(b"\x00\x11claritynet/status\x00\x07offline", connect)                # the last will
        self.assertEqual(self.broker.kinds(), [1])                                       # nothing before a scan worked
        self.service.sync(shot(device(PHONE)))
        self.assertTrue(self.holds(self.STATE, b"home"))
        topics = [topic for topic, *_ in self.broker.published()]
        self.assertLess(topics.index(self.TRACKER), topics.index(self.STATE))             # the config before its state
        self.assertEqual(self.broker.holds()["claritynet/status"], b"online")
        self.service.sync(shot(device(PHONE, away=True)))                                # gone after the grace time
        self.assertTrue(self.holds(self.STATE, b"not_home"))
        count = len(self.broker.published())
        self.service.sync(shot(device(PHONE, away=True)))                                # nothing new: nothing sent
        self.service.sync(shot(device(PHONE, watch=False, away=True)))                   # not watched any more
        self.assertTrue(self.broker.wait(lambda b: self.TRACKER not in b.holds() and self.STATE not in b.holds()))
        removed = [(t, q) for t, p, q, r in self.broker.published()[count:] if not p]
        self.assertEqual(removed, [(self.TRACKER, 1), (self.STATE, 0)])

    def test_reconnects_and_sends_the_current_states_again(self):
        self.turn_on()
        self.service.sync(shot(device(PHONE)))
        self.broker.drop = 2                                                             # breaks during the first round
        self.service.start()
        self.assertTrue(self.broker.wait(lambda b: b.kinds().count(1) == 2 and b.holds().get(self.STATE) == b"home"))
        self.assertEqual(self.service.state()["status"]["state"], "connected")

    def test_stop_says_offline_and_turning_off_removes_everything(self):
        self.turn_on()
        self.service.sync(shot(device(PHONE)))
        self.service.start()
        self.assertTrue(self.holds(self.STATE, b"home"))
        self.service.act({"action": "save", "mqtt": {"on": False}})
        self.assertTrue(self.broker.wait(lambda b: b.holds() == {} and 14 in b.kinds()))
        self.assertTrue(self.broker.wait(lambda b: self.service.state()["status"]["state"] == "off"))
        self.turn_on()
        self.assertTrue(self.holds(self.STATE, b"home"))
        self.service.stop()
        self.assertFalse(self.service.thread.is_alive())
        self.assertEqual(self.broker.holds()["claritynet/status"], b"offline")
        self.assertTrue(self.broker.wait(lambda b: b.kinds()[-1] == 14))                 # DISCONNECT reaches the broker after stop()
        self.assertIn(self.TRACKER, self.broker.holds())                                 # entities stay, unavailable

    def test_turned_off_while_away_from_the_broker_still_removes(self):
        self.turn_on()
        self.service.sync(shot(device(PHONE)))
        self.service.start()
        self.assertTrue(self.holds(self.STATE, b"home"))
        self.service.stop()                                                              # the connection is gone ...
        self.service.stopping.clear()
        self.service.act({"action": "save", "mqtt": {"on": False}})                      # ... when it is turned off
        self.service.start()
        self.assertTrue(self.broker.wait(lambda b: b.holds() == {}))
        self.assertEqual(self.service.retained, {})

    def test_a_broker_that_is_down_never_holds_up_sync(self):
        self.service.act({"action": "save", "mqtt": {"on": True, "host": "127.0.0.1", "port": 1883}})
        with mock.patch.object(mqtt.logs, "server", True), mock.patch.object(mqtt.socket, "create_connection", side_effect=ConnectionRefusedError):
            self.service.start()
            self.assertTrue(self.broker.wait(lambda b: mqtt.log.called))
            self.service.sync(shot(device(PHONE)))                                       # returns at once
            self.assertEqual(self.service.state()["status"]["state"], "error")
            mqtt.log.assert_called_once_with("WARN", "Home Assistant (MQTT): Can't reach broker: nothing answers on 127.0.0.1 port 1883. Trying again in 0.05 s.")
            self.service.stop()


if __name__ == "__main__":
    unittest.main()
