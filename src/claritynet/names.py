# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Device names: reverse DNS, multicast DNS (one device at a time and network-wide), NetBIOS, UPnP, and the
names devices give themselves when they join (DHCP)."""

import html
import http.client
import random
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .system import is_device_mac

MDNS_GROUP = ("224.0.0.251", 5353)
SSDP_GROUP = ("239.255.255.250", 1900)
M_SEARCH = (b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\n'
            b'ST: ssdp:all\r\n\r\n')
LOCATION_RE = re.compile(rb"^location:[ \t]*http://([0-9.]+)(?::(\d{1,5}))?(/\S*)?\s*$", re.IGNORECASE | re.MULTILINE)
ADDRESS_LABEL = re.compile(r"[\d-]*")             # "192-168-1-4": an address, not a name
UPNP_FIELDS = tuple((field, re.compile(rf"<{field}>([^<]{{1,120}})</{field}>".encode()))
                    for field in ("friendlyName", "manufacturer", "modelName"))
DHCP_COOKIE = b"\x63\x82\x53\x63"
DHCP_SYSTEMS = (("android-dhcp-", "Android "), ("MSFT", "Windows"), ("dhcpcd", "Linux"), ("udhcp", "Linux"))
NBSTAT = b"\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"   # "who are you?", any name


def reverse_dns(ip):
    """The name your router (or the system) has on file for an address."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        return ""
    # Docker, Podman and similar tools write their own names (host.docker.internal ...) into the
    # hosts file for whatever address this computer had then; they never name another device.
    return "" if name == ip or name.lower().rstrip(".").endswith(".internal") else name


def dns_read_name(data, pos):
    """Read one (possibly compressed) name from a DNS message. Returns (name, next position)."""
    labels, after, hops = [], None, 0
    while True:
        size = data[pos]
        if size == 0:
            pos += 1
            break
        if size & 0xC0 == 0xC0:                   # pointer to an earlier spot in the message
            after = after if after is not None else pos + 2
            pos = ((size & 0x3F) << 8) | data[pos + 1]
            hops += 1
            if hops > 16:
                raise ValueError("looping DNS name")
            continue
        labels.append(data[pos + 1:pos + 1 + size].decode("utf-8", "replace"))
        pos += 1 + size
    return ".".join(labels), after if after is not None else pos


def parse_records(reply):
    """Every record in a DNS reply as (type, name, value). PTR, CNAME and SRV values are names,
    A values are addresses, TXT values are {key: value}; other types are skipped."""
    records = []
    questions, answers, authority, extra = struct.unpack(">HHHH", reply[4:12])
    pos = 12
    for _ in range(questions):
        pos = dns_read_name(reply, pos)[1] + 4
    for _ in range(answers + authority + extra):
        name, pos = dns_read_name(reply, pos)
        kind, _, _, size = struct.unpack(">HHIH", reply[pos:pos + 10])
        pos += 10
        if kind in (5, 12):
            records.append((kind, name, dns_read_name(reply, pos)[0]))
        elif kind == 33:
            records.append((kind, name, dns_read_name(reply, pos + 6)[0]))
        elif kind == 1 and size == 4:
            records.append((kind, name, socket.inet_ntoa(reply[pos:pos + 4])))
        elif kind == 16:
            txt, at = {}, pos
            while at < pos + size:
                item = reply[at + 1:at + 1 + reply[at]].decode("utf-8", "replace")
                key, _, value = item.partition("=")
                txt[key.lower()] = value
                at += 1 + reply[at]
            records.append((kind, name, txt))
        pos += size
    return records


def parse_ptr(reply):
    """The first PTR (name) answer in a DNS reply, or ''."""
    return next((value for kind, _, value in parse_records(reply) if kind == 12), "")


def dns_header(ident, questions):
    """A DNS message header asking `questions` questions."""
    return struct.pack(">HHHHHH", ident, 0, questions, 0, 0, 0)


def dns_question(name, kind=12):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00" + struct.pack(">HH", kind, 1)


def reverse_name(ip):
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


def mdns_name(ip, port=5353, timeout=1.2):
    """Ask a device directly for its own name. Apple and Google devices, printers and many
    smart-home gadgets answer this (multicast DNS); everything else simply stays silent."""
    query = dns_header(random.randint(1, 0xFFFF), 1) + dns_question(reverse_name(ip))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.send(query)
            return parse_ptr(sock.recv(4096))
    except (OSError, ValueError, IndexError, struct.error):
        return ""


BONJOUR = (      # services whose advertised name is the one people gave the device ("Sam's iPhone"), best first
    "_device-info._tcp.local", "_companion-link._tcp.local", "_airplay._tcp.local", "_raop._tcp.local",
    "_googlecast._tcp.local", "_homekit._tcp.local", "_ipp._tcp.local", "_printer._tcp.local",
    "_smb._tcp.local", "_apple-mobdev2._tcp.local", "_workstation._tcp.local",
)


def bonjour_names(replies):
    """[(sender ip, records)] from multicast DNS -> {ip: name}. A friendly service name wins over
    a plain host name such as 'Sams-iPhone.local'."""
    friendly, hosts, where = {}, {}, {}           # friendly: ip -> (rank, name)
    for _, records in replies:
        for kind, name, value in records:
            if kind == 1:
                where[name.lower()] = value
    for sender, records in replies:
        texts = {name: value for kind, name, value in records if kind == 16}
        for kind, name, value in records:
            instance, _, service = name.partition("._")
            if kind == 33 and "_" + service in BONJOUR:
                ip = where.get(value.lower(), sender)
                rank = BONJOUR.index("_" + service)
                label = texts.get(name, {}).get("fn") or instance
                label = label.split("@", 1)[-1]           # AirPlay speakers: "A1B2C3D4E5F6@Kitchen"
                label = re.sub(r"\s*\[[0-9a-fA-F:]+\]$", "", label)   # Linux: "nas [b8:27:eb:..]"
                if label and (ip not in friendly or rank < friendly[ip][0]):
                    friendly[ip] = (rank, label)
            elif kind == 12 and name.endswith(".in-addr.arpa"):
                ip = ".".join(reversed(name.split(".")[:4]))
                hosts.setdefault(ip, value)
            elif kind == 1:
                hosts.setdefault(value, name)
    named = {ip: friendly[ip][1] if ip in friendly else short_name(hosts.get(ip, "")) for ip in set(friendly) | set(hosts)}
    return {ip: name for ip, name in named.items() if name}


def mdns_browse(addresses, local="", seconds=3.5):
    """Ask the whole network at once (multicast DNS) for names and for the services above.
    Phones that ignore pings often answer this, which also makes them show up in the list."""
    questions = [dns_question(name) for name in BONJOUR] + [dns_question(reverse_name(ip)) for ip in addresses]
    packets = [questions[at:at + 24] for at in range(0, len(questions), 24)]
    replies = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as sock:
            # Many responders (Windows, Android) only answer questions sent from port 5353, and answer
            # to the whole group, so share that port with the system's own responder and listen there.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT"):
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            try:
                sock.bind(("", 5353))
                group = socket.inet_aton(MDNS_GROUP[0]) + socket.inet_aton(local or "0.0.0.0")
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
            except OSError:
                pass                              # still works for responders that reply to any port
            if local:                             # leave through the Wi-Fi card, not a VPN or WSL adapter
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            sock.settimeout(0.2)
            ident = random.randint(1, 0xFFFF)
            deadline, resend = time.monotonic() + seconds, 0.0
            while time.monotonic() < deadline:
                if time.monotonic() >= resend:    # ask three times: a dozing phone may miss the first
                    for part in packets:
                        try:
                            sock.sendto(dns_header(ident, len(part)) + b"".join(part), MDNS_GROUP)
                        except OSError:
                            pass
                    resend = time.monotonic() + seconds / 3
                try:
                    data, (sender, _) = sock.recvfrom(9000)
                except socket.timeout:
                    continue
                if sender != local and len(data) > 12 and data[2] & 0x80:
                    try:
                        replies.append((sender, parse_records(data)))
                    except (ValueError, IndexError, struct.error):
                        pass
    except OSError:
        pass
    return bonjour_names(replies)


def parse_nbstat(reply):
    """The computer's own name from a NetBIOS status reply: its first unique name of type 0, or ''."""
    if len(reply) < 57 or not reply[2] & 0x80:
        return ""
    for at in range(57, 57 + 18 * reply[56], 18):
        entry = reply[at:at + 18]
        if len(entry) == 18 and entry[15] == 0 and not entry[16] & 0x80:
            return entry[:15].decode("ascii", "replace").strip()      # names are padded with spaces
    return ""


def netbios_name(ip, port=137, timeout=1.0):
    """Ask a device for its Windows network name (NetBIOS). NAS boxes, printers and Windows PCs with
    sharing on answer; the rest stay silent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.send(struct.pack(">H", random.randint(1, 0xFFFF)) + NBSTAT)
            return parse_nbstat(sock.recv(2048))
    except OSError:
        return ""


def dhcp_system(tag):
    """A DHCP system tag -> the system shown: 'android-dhcp-14' -> 'Android 14', 'MSFT 5.0' -> 'Windows'."""
    for start, system in DHCP_SYSTEMS:
        if tag.startswith(start):
            return (system + tag[len(start):]).strip() if system.endswith(" ") else system
    return ""


def parse_dhcp(data):
    """A device asking for an address as it joins: (hardware address, the name it gives itself, its system),
    or None. Phones that ignore every question still say their name here ("Galaxy-A54")."""
    if len(data) < 240 or data[0] != 1 or data[236:240] != DHCP_COOKIE:
        return None
    options, at = {}, 240
    while at + 1 < len(data) and data[at] != 255:
        if data[at] == 0:                         # padding
            at += 1
            continue
        options[data[at]] = data[at + 2:at + 2 + data[at + 1]]
        at += 2 + data[at + 1]
    mac = ":".join(f"{byte:02x}" for byte in data[28:34])
    if not is_device_mac(mac):
        return None
    name = " ".join(options.get(12, b"").decode("utf-8", "replace").split())[:60]
    return mac, name, dhcp_system(options.get(60, b"").decode("ascii", "replace"))


class DhcpListener:
    """Hears devices join the network. Their request for an address goes to everyone and carries their
    name and system, which are handed to `on_heard(mac, name, system)`."""

    def __init__(self, on_heard, port=67):
        self.on_heard, self.port = on_heard, port

    def start(self):
        """Listen in the background. False when this computer won't allow it: the port is taken, or
        Linux keeps ports below 1024 for administrators."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("", self.port))
        except OSError:
            sock.close()
            return False
        threading.Thread(target=self._listen, args=(sock,), daemon=True).start()
        return True

    def _listen(self, sock):
        with sock:
            while True:
                try:
                    data = sock.recv(2048)
                except ConnectionResetError:      # Windows reports an earlier refusal here; keep going
                    continue
                except OSError:
                    return
                heard = parse_dhcp(data)
                if heard and (heard[1] or heard[2]):
                    self.on_heard(*heard)


def ssdp_locations(addresses, local="", seconds=2.0):
    """Ask UPnP devices (TVs, speakers, consoles, routers) where their description page is: {ip: (port, path)}.
    One question goes to the whole network and one to each address, because many routers drop multicast.
    Only pages on the device's own address are kept."""
    wanted, found = set(addresses), {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((local, 0))
            if local:                             # leave through the Wi-Fi card, not a VPN or WSL adapter
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            for target in [SSDP_GROUP] + [(ip, SSDP_GROUP[1]) for ip in sorted(wanted)]:
                try:
                    sock.sendto(M_SEARCH, target)
                except OSError:
                    pass
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                sock.settimeout(max(0.01, deadline - time.monotonic()))
                try:
                    data, (sender, _) = sock.recvfrom(4096)
                except socket.timeout:
                    break
                except ConnectionResetError:      # Windows: an address said no to its question
                    continue
                match = LOCATION_RE.search(data)
                if match and sender in wanted and match.group(1).decode() == sender:
                    path = (match.group(3) or b"/").decode("ascii", "replace")
                    found.setdefault(sender, (int(match.group(2) or 80), path))
    except OSError:
        pass
    return found


def upnp_description(ip, port, path, timeout=1.5):
    """Read a device's UPnP description page: {"name": "Living Room TV", "model": "Samsung Q60"}.
    Plain HTTP to the device itself: no proxy, no redirects, at most 64 KB."""
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": "claritynet"})
            reply = conn.getresponse()
            body = reply.read(65536) if reply.status == 200 else b""
        finally:
            conn.close()
    except (OSError, http.client.HTTPException, ValueError):
        return {}
    fields = {}
    for field, pattern in UPNP_FIELDS:
        match = pattern.search(body)
        if match:
            fields[field] = " ".join(html.unescape(match.group(1).decode("utf-8", "replace")).split())
    # Windows media sharing writes "PC-NAME: user@example.com": keep the device part only.
    name = fields.get("friendlyName", "").split(":", 1)[0].strip()
    maker, model = fields.get("manufacturer", ""), fields.get("modelName", "")
    first = re.split(r"[\s,.]+", maker.lower())[0] if maker else ""
    if first and first not in model.lower():
        model = f"{maker} {model}".strip()
    return {key: value for key, value in (("name", "" if "@" in name else name), ("model", model)) if value}


def upnp_browse(addresses, local=""):
    """{ip: {"name", "model"}} from every UPnP device that answers."""
    places = ssdp_locations(addresses, local)
    if not places:
        return {}
    with ThreadPoolExecutor(max_workers=min(8, len(places))) as pool:
        jobs = {ip: pool.submit(upnp_description, ip, *place) for ip, place in places.items()}
    return {ip: job.result() for ip, job in jobs.items() if job.result()}


class NameLookups:
    """Looks names up in the background, so one slow answer can't hold up the scan."""

    def __init__(self):
        self.dns, self.mdns, self.netbios, self.bonjour, self.upnp, self.threads, self.extra = {}, {}, {}, {}, {}, {}, []

    def browse(self, addresses, local=""):
        """Start the network-wide questions in the background: multicast DNS and UPnP."""
        for ask, store in ((mdns_browse, self.bonjour), (upnp_browse, self.upnp)):
            self.extra.append(threading.Thread(target=self._gather, args=(ask, store, addresses, local), daemon=True))
            self.extra[-1].start()

    @staticmethod
    def _gather(ask, store, addresses, local):
        store.update(ask(addresses, local))

    def start(self, addresses):
        for ip in addresses:
            if ip in self.threads:
                continue
            self.threads[ip] = [threading.Thread(target=self._ask, args=(ask, store, ip), daemon=True)
                                for ask, store in ((reverse_dns, self.dns), (mdns_name, self.mdns), (netbios_name, self.netbios))]
            for thread in self.threads[ip]:
                thread.start()

    @staticmethod
    def _ask(ask, store, ip):
        name = ask(ip)
        if name:
            store[ip] = name

    def wait(self, seconds):
        """Give the lookups up to `seconds` more, then return {ip: name} for whatever came back.
        Names people gave a device (Bonjour, UPnP) win over system names (multicast DNS, NetBIOS, the router)."""
        deadline = time.monotonic() + seconds
        pending = [thread for pair in self.threads.values() for thread in pair] + self.extra
        for thread in pending:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            thread.join(left)
        return {ip: self.bonjour.get(ip) or self.upnp.get(ip, {}).get("name") or self.mdns.get(ip)
                or self.netbios.get(ip) or self.dns.get(ip, "") for ip in set(self.threads) | set(self.bonjour) | set(self.upnp)}


def short_name(host):
    """'Sams-iPhone.local' -> 'Sams-iPhone'. Names that are only an address in disguise are dropped."""
    if " " in host.strip():                      # a name a person typed ("Sam's iPhone"), keep it whole
        return host.strip()
    label = host.strip().rstrip(".").split(".")[0].lstrip("_")
    return "" if ADDRESS_LABEL.fullmatch(label) else label
