# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Home Assistant presence over MQTT: each watched device as a device tracker ("home" or "not_home"), and three
sensors, found by Home Assistant with no YAML (MQTT discovery). A small MQTT 3.1.1 client of its own (socket and ssl):
CONNECT with a last will, PUBLISH at QoS 0 and 1, PINGREQ to keep the connection; it never subscribes."""

import ipaddress
import json
import re
import secrets
import socket
import ssl
import struct
import threading
import time

from .alerts import Invalid, MASK
from . import log as logs
from .log import log
from .store import MQTT
from .system import MAC

TOPIC = "claritynet"                              # every state topic starts with this
STATUS = TOPIC + "/status"                        # "online" while ClarityNet runs; the last will says "offline"
KEEPALIVE = 60                                    # seconds the broker waits for a packet before it sends the last will
PING_EVERY = KEEPALIVE / 2                        # a quiet connection sends PINGREQ this often
TIMEOUT = 10                                      # seconds for connecting and for each answer
FIRST_WAIT, MOST_WAIT = 5, 300                    # reconnect waits: this first, doubling up to this
TLS_PORT = 8883
HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")    # a broker name or IPv4 address
PREFIX = re.compile(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*")              # a discovery prefix: no wildcards, no / at the ends
USER = re.compile(r"[^\x00-\x1f\x7f]{1,100}")
PASSWORD = re.compile(r"[^\x00-\x1f\x7f]{1,200}")
CONNECT, CONNACK, PUBLISH, PUBACK, PINGREQ, PINGRESP, DISCONNECT = 1, 2, 3, 4, 12, 13, 14   # packet types
REFUSED = {1: "The broker doesn't speak MQTT 3.1.1.", 2: "The broker refused ClarityNet's client name.",
           3: "The broker is not ready. Try again in a moment.", 4: "The broker refused the user or password.",
           5: "The broker refused this user. Check its rights at the broker."}


class MqttError(Exception):
    """The broker can't be used now, with the reason for the person."""


# ---- packets (MQTT 3.1.1, OASIS standard, section 2 and 3) ----

def remaining(size):
    """The remaining length of a packet: 7 bits a byte, the high bit says another byte follows."""
    out = bytearray()
    while True:
        size, byte = divmod(size, 128)
        out.append(byte | (0x80 if size else 0))
        if not size:
            return bytes(out)


def field(value):
    """A UTF-8 string or bytes with its 2-byte length in front."""
    data = value.encode("utf-8") if isinstance(value, str) else value
    return struct.pack("!H", len(data)) + data


def packet(kind, body=b"", flags=0):
    return bytes([kind << 4 | flags]) + remaining(len(body)) + body


def connect_packet(client, user="", password="", will=None):
    """CONNECT: clean session, KEEPALIVE, and `will` (topic, message) kept by the broker (retained, QoS 1) and sent when
    the connection breaks without DISCONNECT. A password goes only with a user (3.1.1 allows no other way)."""
    flags, payload = 0x02, field(client)
    if will:
        flags |= 0x04 | 0x08 | 0x20               # will, will QoS 1, will retain
        payload += field(will[0]) + field(will[1])
    if user:
        flags |= 0x80
        payload += field(user)
        if password:
            flags |= 0x40
            payload += field(password)
    return packet(CONNECT, field("MQTT") + bytes([4, flags]) + struct.pack("!H", KEEPALIVE) + payload)


def publish_packet(topic, payload, qos=0, retain=True, pid=0):
    """PUBLISH: retained by default (Home Assistant reads it again after its own restart); QoS 1 carries a packet id."""
    return packet(PUBLISH, field(topic) + (struct.pack("!H", pid) if qos else b"") + payload, qos << 1 | int(retain))


def as_json(data):
    """Names as JSON strings, any character (quotes, emoji) safe."""
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ---- what Home Assistant gets ----

def facts(shot, link=""):
    """What Home Assistant is told, from Scanner.snapshot(): the watched devices with a hardware address (home while
    not away: a device missing from a scan stays home for the "Gone after" time), the counts, the internet (None while
    the check is off), the version, and the dashboard address."""
    devices = sorted(({"mac": d["mac"], "name": d["name"], "maker": d["vendor"], "home": not d["away"]}
                      for d in shot["devices"] if d["watch"] and MAC.fullmatch(d["mac"] or "")), key=lambda d: d["mac"])
    internet = shot["internet"]["ms"] is not None if shot["settings"]["internet"] else None
    return {"devices": devices, "online": sum(not (d["away"] or d["missing"]) for d in shot["devices"]),
            "new": sum(bool(d["new"]) for d in shot["devices"]), "internet": internet, "version": shot.get("version", ""),
            "link": link if link.startswith(("http://", "https://")) else ""}


def messages(known, prefix):
    """What the broker should hold for Home Assistant, in the order to send it: "online", the discovery configs, then
    the states. {topic: (payload, qos)}; every one is retained."""
    hub = {"identifiers": ["claritynet"], "name": "ClarityNet", "manufacturer": "LucidaraSoft", "model": "ClarityNet",
           "sw_version": known["version"], **({"configuration_url": known["link"]} if known["link"] else {})}
    configs, states = {}, {}
    for device in known["devices"]:
        mac = device["mac"].replace(":", "")
        state = f"{TOPIC}/device/{mac}"
        configs[f"{prefix}/device_tracker/claritynet_{mac}/config"] = {
            "unique_id": f"claritynet_{mac}", "name": None, "state_topic": state, "payload_home": "home",
            "payload_not_home": "not_home", "source_type": "router", "availability_topic": STATUS,
            "device": {"identifiers": [f"claritynet_{mac}"], "connections": [["mac", device["mac"]]], "name": device["name"],
                       **({"manufacturer": device["maker"]} if device["maker"] else {}), "via_device": "claritynet"}}
        states[state] = "home" if device["home"] else "not_home"
    for name, title, icon in (("devices_online", "Devices online", "mdi:lan-connect"), ("new_devices", "New devices", "mdi:new-box")):
        configs[f"{prefix}/sensor/claritynet/{name}/config"] = {
            "unique_id": f"claritynet_{name}", "name": title, "state_topic": f"{TOPIC}/{name}", "state_class": "measurement",
            "icon": icon, "availability_topic": STATUS, "device": hub}
    states[f"{TOPIC}/devices_online"], states[f"{TOPIC}/new_devices"] = str(known["online"]), str(known["new"])
    if known["internet"] is not None:
        configs[f"{prefix}/binary_sensor/claritynet/internet/config"] = {
            "unique_id": "claritynet_internet", "name": "Internet", "device_class": "connectivity",
            "state_topic": f"{TOPIC}/internet", "availability_topic": STATUS, "device": hub}
        states[f"{TOPIC}/internet"] = "ON" if known["internet"] else "OFF"
    out = {STATUS: (b"online", 1)}
    out.update((topic, (as_json(config), 1)) for topic, config in configs.items())
    out.update((topic, (state.encode("utf-8"), 0)) for topic, state in states.items())
    return out


# ---- one connection ----

def unreachable(problem, host, port):
    """The reason a connection failed, for the person."""
    if isinstance(problem, socket.gaierror):
        return f"Can't reach broker: no device is called {host}."
    if isinstance(problem, socket.timeout):
        return f"Can't reach broker: {host} did not answer in {TIMEOUT} seconds."
    if isinstance(problem, ConnectionRefusedError):
        return f"Can't reach broker: nothing answers on {host} port {port}."
    return f"Can't reach broker: {(problem.strerror or 'the connection failed').rstrip('.').lower()}."


class Link:
    """One connection to the broker. Connecting sends CONNECT and waits for its answer (MqttError with the reason);
    then PUBLISH and PINGREQ, each waiting for the broker's answer. TLS checks the broker's certificate and name."""

    def __init__(self, config, password, client, will=None):
        host, port = config["host"], config["port"]
        self.host, self.pid = host, 0
        try:
            sock = socket.create_connection((host, port), timeout=TIMEOUT)
        except OSError as problem:
            raise MqttError(unreachable(problem, host, port)) from None
        if config["tls"]:
            try:
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError:
                sock.close()
                raise MqttError(f"{host} has a certificate this computer doesn't trust. Turn TLS off on your home "
                                "network, or give the broker a real certificate.") from None
            except OSError:                       # ssl.SSLError and timeouts are OSErrors
                sock.close()
                raise MqttError(f"No secure connection with {host}. Is TLS on at the broker? It usually uses port {TLS_PORT}.") from None
        self.sock = sock
        try:
            self.talk(connect_packet(client, config["user"], password, will), CONNACK)
        except MqttError:
            self.close()
            raise

    def talk(self, data, want=None, pid=None):
        """Send one packet; with `want`, read until that answer comes (for a packet id: that one). The body of the
        answer, or None."""
        try:
            self.sock.sendall(data)
            while want:
                kind, body = self.read()
                if kind == CONNACK and want == CONNACK:
                    code = body[1] if len(body) == 2 else -1
                    if code:
                        raise MqttError(REFUSED.get(code, "The broker sent something that is not MQTT."))
                    return body
                if kind == want and (pid is None or body[:2] == struct.pack("!H", pid)):
                    return body
        except socket.timeout:
            raise MqttError(f"Lost the broker: {self.host} stopped answering.") from None
        except OSError as problem:
            raise MqttError(f"Lost the broker: {(problem.strerror or 'the connection broke').rstrip('.').lower()}.") from None
        return None

    def read(self):
        """(packet type, body) of the next packet from the broker."""
        head = self.exact(1)[0]
        size, shift = 0, 0
        for _ in range(4):
            byte = self.exact(1)[0]
            size |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return head >> 4, self.exact(size)
        raise MqttError("The broker sent something that is not MQTT.")

    def exact(self, size):
        data = b""
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if not chunk:
                raise MqttError(f"Lost the broker: {self.host} closed the connection.")
            data += chunk
        return data

    def publish(self, topic, payload, qos):
        if qos:
            self.pid = self.pid % 65535 + 1
            self.talk(publish_packet(topic, payload, 1, pid=self.pid), PUBACK, self.pid)
        else:
            self.talk(publish_packet(topic, payload))

    def ping(self):
        self.talk(packet(PINGREQ), PINGRESP)

    def disconnect(self):
        """A clean goodbye: the broker then drops the last will (send "offline" first)."""
        try:
            self.sock.sendall(packet(DISCONNECT))
        except OSError:
            pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


# ---- the service ----

class Mqtt:
    """Settings > Connected apps > Home Assistant (MQTT), server mode. The broker settings live in the store
    (settings["mqtt"], fields of store.MQTT), the password in secrets.json (alerts.Secrets, under the name "mqtt"). One
    thread keeps the connection: pings, reconnects with growing waits, and after each connect it sends again everything
    the broker should hold. Scans and the page never wait for it: sync() only notes the new facts. A device no longer
    watched, and everything when it is turned off, gets an empty retained config, so Home Assistant removes it."""

    def __init__(self, store, secrets_store):
        self.store, self.secrets = store, secrets_store
        self.lock, self.wake, self.stopping = threading.Lock(), threading.Event(), threading.Event()
        self.known, self.generation = None, 0     # the latest facts() (None before a scan worked); bumped by each save
        self.status = {"state": "off", "text": "Off", "at": time.time()}
        self.retained = {}                        # topic -> payload this broker holds from us (thread only; None: send again)
        self.held = None                          # the settings of that broker (thread only)
        self.client = "claritynet-" + secrets.token_hex(4)
        self.thread = None

    def config(self):
        with self.store.lock:
            return dict(self.store.settings["mqtt"])

    def password(self):
        return self.secrets.get("mqtt").get("password", "")

    def state(self):
        """For the page: the settings, the password only as "••••" when one is saved, and how the connection is."""
        with self.lock:
            status = dict(self.status)
        return dict(self.config(), password=MASK if self.password() else "", status=status)

    # ---- the page ----

    def act(self, data):
        """/api/integrations: {"action": "save" | "test", "mqtt": {...}}. Fields not sent keep their saved value (the
        password too: the page never has it; "" removes it). Test returns {"ok", "text"}; save returns None."""
        action, sent = data.get("action"), data.get("mqtt")
        if action not in ("save", "test") or not isinstance(sent, dict):
            raise ValueError
        config, password = self.clean(sent)
        if action == "test":
            return self.test(config, password)
        self.secrets.put("mqtt", {"password": password})
        self.store.set_mqtt(config)
        with self.lock:
            self.generation += 1
        if config["on"]:
            self.say("connecting", "Connecting…")      # new settings: the last problem may be gone
        self.wake.set()
        return None

    def clean(self, sent):
        """(settings, password) from what the page sent, checked. Raises Invalid (naming the field) or ValueError."""
        old = self.config()
        config = {name: sent.get(name, old[name]) for name in MQTT}
        password = sent.get("password", self.password())
        if not (all(type(config[name]) is type(usual) for name, usual in MQTT.items()) and isinstance(password, str)):
            raise ValueError
        config.update(host=config["host"].strip(), user=config["user"].strip(), prefix=config["prefix"].strip() or MQTT["prefix"])
        if config["host"] or config["on"]:
            if not config["host"]:
                raise Invalid("Type the broker's name or address, like 192.168.1.10.", "host")
            if not (HOST.fullmatch(config["host"]) or self.ipv6(config["host"])):
                raise Invalid("Type the name or address only, like 192.168.1.10 or homeassistant.local (no mqtt:// and no port).", "host")
        if not 1 <= config["port"] <= 65535:
            raise Invalid("Pick a port from 1 to 65535. Brokers use 1883, or 8883 with TLS.", "port")
        if config["user"] and not USER.fullmatch(config["user"]):
            raise Invalid("Use at most 100 characters.", "user")
        if password and not PASSWORD.fullmatch(password):
            raise Invalid("Use at most 200 characters, on one line.", "password")
        if password and not config["user"]:
            if "password" in sent:
                raise Invalid("Type the user that goes with this password.", "user")
            password = ""                         # the user was removed: its saved password goes with it
        if len(config["prefix"]) > 64 or not PREFIX.fullmatch(config["prefix"]):
            raise Invalid("Use letters, numbers, - and _ (and / between parts). Home Assistant's own is homeassistant.", "prefix")
        return config, password

    @staticmethod
    def ipv6(text):
        try:
            return ipaddress.ip_address(text).version == 6
        except ValueError:
            return False

    def test(self, config, password):
        """Connect once with these settings and say how it went (nothing is published)."""
        if not config["host"]:
            raise Invalid("Type the broker's name or address, like 192.168.1.10.", "host")
        try:
            link = Link(config, password, self.client + "-test")
        except MqttError as problem:
            return {"ok": False, "text": str(problem)}
        link.disconnect()
        link.close()
        return {"ok": True, "text": f"Connected to {config['host']}."}

    # ---- the scanner ----

    def sync(self, shot, link=""):
        """New facts from a scan or a change on the page (Scanner.share): the thread sends what changed."""
        known = facts(shot, link)
        with self.lock:
            if known == self.known:
                return
            self.known = known
        self.wake.set()

    # ---- the thread ----

    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        """At quit: "offline" (Home Assistant shows the entities as unavailable), then a clean goodbye, within a few
        seconds."""
        self.stopping.set()
        self.wake.set()
        if self.thread:
            self.thread.join(3)

    def pause(self, seconds=None):
        self.wake.wait(seconds)
        self.wake.clear()

    def run(self):
        try:
            self.keep_up()
        except Exception as problem:              # the top of this thread: say it, never take ClarityNet down
            self.say("error", f"Stopped ({type(problem).__name__}: {problem}). Start ClarityNet again.")

    def keep_up(self):
        wait = 0
        while not self.stopping.is_set():
            with self.lock:
                generation = self.generation
            config = self.config()
            if not (config["on"] and config["host"]):
                if self.retained:                 # turned off while the connection was down: remove the entities now
                    self.clear()
                self.say("off", "Off")
                self.pause()
                continue
            with self.lock:
                retry = self.status["state"] == "error"
            if not retry:                         # while it fails, the page keeps showing why
                self.say("connecting", "Connecting…")
            try:
                link = Link(config, self.password(), self.client, will=(STATUS, b"offline"))
            except MqttError as problem:
                wait = min(MOST_WAIT, wait * 2 or FIRST_WAIT)
                self.say("error", str(problem), wait)
                self.pause(wait)
                continue
            wait = 0
            self.say("connected", "Connected", where=f"{config['host']}:{config['port']}")
            try:
                self.serve(link, config, generation)
            except MqttError as problem:
                wait = FIRST_WAIT
                self.say("error", str(problem), wait)
                self.pause(wait)
            finally:
                link.close()

    def serve(self, link, config, generation):
        """One connection: send what the broker should hold, then keep it up to date until the settings change or
        ClarityNet stops."""
        self.retained, self.held = dict.fromkeys(self.retained), config   # a new connection: everything goes again
        last = time.monotonic()
        while True:
            if self.stopping.is_set():
                link.publish(STATUS, b"offline", 1)
                link.disconnect()
                return
            with self.lock:
                changed, known = self.generation != generation, self.known
            if changed:
                now = self.config()
                if not now["on"] or now["prefix"] != config["prefix"]:
                    self.send(link, {})           # turned off: Home Assistant removes every entity
                else:
                    link.publish(STATUS, b"offline", 1)
                link.disconnect()
                return
            if self.send(link, messages(known, config["prefix"]) if known else {}):
                last = time.monotonic()
            left = PING_EVERY - (time.monotonic() - last)
            if left <= 0:
                link.ping()
                last = time.monotonic()
            else:
                self.pause(left)

    def clear(self):
        """Connect once more to the broker that holds our entities and remove them all; when it can't be reached, they
        stay there (Home Assistant shows them unavailable)."""
        try:
            link = Link(self.held, self.password(), self.client, will=(STATUS, b"offline"))
        except MqttError:
            self.retained = {}
            return
        try:
            self.send(link, {})
            link.disconnect()
        except MqttError:
            self.retained = {}
        finally:
            link.close()

    def send(self, link, wanted):
        """Publish what changed: each message the broker should hold and doesn't, and an empty retained message for each
        one it holds from us that is no longer wanted (an empty config removes that entity). True when anything went."""
        went = False
        for topic in [topic for topic in self.retained if topic not in wanted]:
            link.publish(topic, b"", 1 if topic.endswith("/config") or topic == STATUS else 0)
            del self.retained[topic]
            went = True
        for topic, (payload, qos) in wanted.items():
            if self.retained.get(topic) != payload:
                link.publish(topic, payload, qos)
                self.retained[topic] = payload
                went = True
        return went

    def say(self, state, text, wait=None, where=""):
        """The connection's status for the page, and a log line (server mode) when it changes."""
        with self.lock:
            same = self.status["state"] == state and self.status["text"] == text
            if not same:
                self.status = {"state": state, "text": text, "at": time.time()}
        if same or not logs.server or state == "connecting":
            return
        if state == "connected":
            log("INFO", f"Home Assistant (MQTT): connected to {where}")
        elif state == "error":
            log("WARN", f"Home Assistant (MQTT): {text}" + (f" Trying again in {wait} s." if wait else ""))
        else:
            log("INFO", "Home Assistant (MQTT): off")
