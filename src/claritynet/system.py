# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Talking to the operating system: addresses, routes, ping, the ARP table and port knocks."""

import ipaddress
import os
import platform
import re
import socket
import struct
import subprocess
import time
import uuid
from pathlib import Path

SYSTEM = platform.system()                      # "Windows", "Darwin" (macOS) or "Linux"
MAX_ADDRESSES = 1024                            # biggest range one scan will cover (a /22)

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)   # Windows: no console flash for child processes

IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
MAC_RE = re.compile(r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:-])")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")     # a hardware address as ClarityNet keeps it (norm_mac)


class ScanError(Exception):
    """A problem that is shown to the person as written."""


def as_root():
    """This process runs as root (sudo) on Linux or macOS. Never on Windows."""
    return hasattr(os, "geteuid") and os.geteuid() == 0


def as_admin():
    """This process may change the whole computer: root (sudo) on Linux and macOS, a terminal opened as administrator
    on Windows."""
    if SYSTEM != "Windows":
        return as_root()
    import ctypes                                 # Windows only
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def owned_like_folder(path):
    """Run as root (sudo) in a folder that belongs to another user, like the Linux service's data folder: give the new
    file to that user too, so the program that owns the folder can still read and replace it."""
    if as_root():
        folder = os.stat(path.parent)
        if folder.st_uid != 0:
            os.chown(path, folder.st_uid, folder.st_gid)


def run(cmd, timeout=6, env=None):
    """Run a system command quietly. Returns (exit code or None, output text)."""
    try:
        done = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                              timeout=timeout, env=env, creationflags=NO_WINDOW)
        return done.returncode, done.stdout.decode(errors="replace").replace("\r", "")
    except (OSError, subprocess.SubprocessError):
        return None, ""


def norm_mac(raw):
    """'A4-83-E7-1-2-3' or 'a4:83:e7:1:2:3' -> 'a4:83:e7:01:02:03'."""
    return ":".join(part.zfill(2) for part in re.split("[:-]", raw.lower()))


def is_device_mac(mac):
    """True for an address that belongs to one device (not broadcast, multicast or empty)."""
    return mac not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") and not int(mac[:2], 16) & 1


def is_private_mac(mac):
    """Phones, tablets and newer laptops invent an address per network; a flag bit gives that away."""
    return bool(mac) and bool(int(mac[:2], 16) & 2)


def mask_to_prefix(mask):
    return ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen


def local_ip():
    """The address this computer uses on the local network, or None when offline."""
    for target in ("8.8.8.8", "10.255.255.255", "192.168.255.255"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect((target, 80))      # UDP: nothing is sent, this only picks a route
                ip = sock.getsockname()[0]
        except OSError:
            continue
        if not ip.startswith(("127.", "0.")):
            return ip
    return None


def local_addresses():
    """Every private IPv4 address of this computer (home network ranges; not loopback, link-local or the 100.64/10
    range VPNs like Tailscale use): what other devices at home can open. The one this computer uses on the local
    network comes first (others may be virtual machines' networks), then the rest in order. No subprocess."""
    try:
        found = {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    except (OSError, UnicodeError):
        found = set()
    main = local_ip()
    usable = [ip for ip in map(ipaddress.ip_address, found | {main or "127.0.0.1"}) if ip.is_private and not (ip.is_loopback or ip.is_link_local)]
    return [str(ip) for ip in sorted(usable, key=lambda ip: (str(ip) != main, ip))]


def linux_routes():
    """Rows of /proc/net/route as (interface, destination, gateway, netmask)."""
    def address(hexed):
        return ipaddress.ip_address(socket.inet_ntoa(struct.pack("=I", int(hexed, 16))))
    routes = []
    try:
        lines = Path("/proc/net/route").read_text().splitlines()[1:]
    except OSError:
        return routes
    for line in lines:
        cols = line.split()
        if len(cols) >= 8:
            routes.append((cols[0], address(cols[1]), address(cols[2]), address(cols[7])))
    return routes


def parse_ipconfig(text, ip):
    """Windows `ipconfig /all` -> (prefix, mac, adapter name). Matches on shapes, not on words,
    so it works whatever language Windows is set to."""
    mine = re.compile(r"(?<![\d.])%s(?![\d.])" % re.escape(ip))
    for block in re.split(r"\n(?=\S)", text):
        lines = block.splitlines()
        at = next((i for i, line in enumerate(lines) if mine.search(line)), None)
        if at is None:
            continue
        prefix = None
        for line in lines[at + 1:at + 4]:
            mask = re.search(r"\b(255\.\d+\.\d+\.\d+)\b", line)
            if mask:
                prefix = mask_to_prefix(mask.group(1))
                break
        mac = MAC_RE.search(block)
        return prefix, norm_mac(mac.group(1)) if mac else "", lines[0].strip().rstrip(":")
    return None, "", ""


def parse_ifconfig(text, ip):
    """macOS / BSD / Linux `ifconfig` -> (prefix, mac, interface name)."""
    for block in re.split(r"\n(?=\S)", text):
        found = re.search(r"inet\s+(?:addr:)?%s\s.*?(?:netmask|Mask:)\s*(0x[0-9a-fA-F]{8}|[\d.]+)" % re.escape(ip), block)
        if not found:
            continue
        mask = found.group(1)
        prefix = bin(int(mask, 16)).count("1") if mask.startswith("0x") else mask_to_prefix(mask)
        mac = re.search(r"(?:ether|HWaddr)\s+(\S+)", block)
        return prefix, norm_mac(mac.group(1)) if mac else "", re.split(r"[:\s]", block, maxsplit=1)[0]
    return None, "", ""


def interface_details(ip):
    """(prefix length, hardware address, name) of the network interface that owns `ip`."""
    prefix, mac, name = None, "", ""
    if SYSTEM == "Windows":
        prefix, mac, name = parse_ipconfig(run(["ipconfig", "/all"])[1], ip)
    elif SYSTEM == "Linux":
        routes = linux_routes()
        for iface, dest, gateway, mask in routes:
            try:
                net = ipaddress.ip_network(f"{dest}/{mask}", strict=False)
            except ValueError:
                continue
            if not int(gateway) and 0 < net.prefixlen < 32 and ipaddress.ip_address(ip) in net:
                prefix, name = net.prefixlen, iface
                break
        name = name or next((r[0] for r in routes if not int(r[1]) and not int(r[3])), "")
        try:
            mac = Path(f"/sys/class/net/{name}/address").read_text().strip().lower() if name else ""
        except OSError:
            pass
    if prefix is None and SYSTEM != "Windows":
        found = parse_ifconfig(run(["ifconfig"])[1], ip)
        prefix, mac, name = found[0], mac or found[1], name or found[2]
    if not mac:                                   # last resort: Python's own guess
        node = uuid.getnode()
        if not (node >> 40) & 1:                  # that bit set means "made up, not a real card"
            mac = ":".join(f"{(node >> shift) & 0xff:02x}" for shift in range(40, -8, -8))
    return prefix, mac, name


def link_type(name):
    """'wifi' or 'cable' for a network adapter, from its name (or the system), '' when it can't tell."""
    if not name:
        return ""
    if SYSTEM == "Linux":
        return "wifi" if Path(f"/sys/class/net/{name}/wireless").exists() else "cable"
    if SYSTEM == "Darwin":
        for block in run(["networksetup", "-listallhardwareports"])[1].split("\n\n"):
            if re.search(r"Device:\s*%s\b" % re.escape(name), block):
                return "wifi" if re.search(r"Wi-?Fi|AirPort", block) else "cable"
    low = name.lower()
    if re.search(r"wireless|wi-?fi|wlan|802\.11|drahtlos|sans fil", low):
        return "wifi"
    if re.search(r"ethernet|\blan\b|thunderbolt|\beth\d|\ben\d", low):
        return "cable"
    return ""


CONTAINER_FILES = ("/.dockerenv", "/run/.containerenv")      # Docker, Podman
CONTAINER_WORDS = ("docker", "containerd", "kubepods", "libpod")
BRIDGE_16 = frozenset([ipaddress.ip_network(f"172.{n}.0.0/16") for n in range(17, 32)] + [ipaddress.ip_network("10.88.0.0/16")])
BRIDGE_20 = ipaddress.ip_network("192.168.0.0/16")


def in_container():
    """True inside a Docker or Podman container (Linux)."""
    if any(Path(name).exists() for name in CONTAINER_FILES):
        return True
    try:
        text = Path("/proc/1/cgroup").read_text()
    except OSError:
        return False
    return any(word in text for word in CONTAINER_WORDS)


def is_bridge_net(net):
    """A network Docker or Podman gives its containers by default: 172.17-31.x.x/16 or 192.168.x.x/20 (Docker's
    address pools), 10.88.0.0/16 (Podman). Only these exact sizes, so a home network in those ranges isn't mistaken."""
    return net in BRIDGE_16 if net.prefixlen == 16 else net.prefixlen == 20 and net.subnet_of(BRIDGE_20)


def in_docker_bridge():
    """Linux: inside a container whose only network is the container engine's own bridge (started without
    --network host), so a scan can't see the home network. With host networking the container sees the host's own
    interfaces (the home network, docker0 and more), so more than one interface or any other network means no."""
    if SYSTEM != "Linux" or not in_container():
        return False
    nets = {}
    for iface, dest, _, mask in linux_routes():
        if iface != "lo" and int(mask):           # the default route has no network of its own
            nets.setdefault(iface, []).append(ipaddress.ip_network(f"{dest}/{mask}", strict=False))
    return len(nets) == 1 and all(map(is_bridge_net, next(iter(nets.values()))))


def default_gateways():
    """Addresses of the router(s) this computer sends its internet traffic to."""
    if SYSTEM == "Windows":
        text = run(["route", "print", "-4", "0.0.0.0"])[1]
        return re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(%s)\s" % IPV4, text, re.M)
    if SYSTEM == "Linux":
        return [str(gw) for _, dest, gw, mask in linux_routes() if not int(dest) and not int(mask) and int(gw)]
    return re.findall(r"gateway:\s*(%s)" % IPV4, run(["route", "-n", "get", "default"])[1])


def parse_ping(code, text, system=None):
    """(round-trip ms, reply TTL) from one `ping` run, or None when nothing answered."""
    system = system or SYSTEM
    # Windows exits 0 for "Destination host unreachable" too; only a real reply carries a TTL.
    if code != 0 or (system == "Windows" and "TTL=" not in text.upper()):
        return None
    took = re.search(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", text)
    ttl = re.search(r"ttl[=:]\s*(\d+)", text, re.I)
    return (round(float(took.group(1).replace(",", ".")), 1) if took else 0.0, int(ttl.group(1)) if ttl else 0)


ONLINE = {"internet", "full"}                   # the system's own internet check, Windows and NetworkManager words
OFFLINE = {"localnetwork", "subnet", "notraffic", "disconnected", "limited", "portal", "none"}


def parse_online(text):
    """True, False, or None when the system can't tell. Windows `Get-NetConnectionProfile` says Internet,
    LocalNetwork, Subnet, NoTraffic or Disconnected (one line per network); Linux `nmcli networking connectivity`
    says full, limited, portal, none or unknown."""
    words = set(text.lower().split())
    if words & ONLINE:
        return True
    if words & OFFLINE:
        return False
    return None


def online():
    """Whether this computer reaches the internet, as the system's own check last found (Windows, and Linux
    with NetworkManager). Asking sends nothing. None where the system doesn't say (macOS)."""
    if SYSTEM == "Windows":
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", "(Get-NetConnectionProfile).IPv4Connectivity"]
    elif SYSTEM == "Linux":
        cmd = ["nmcli", "-t", "networking", "connectivity"]
    else:
        return None
    code, text = run(cmd, timeout=8)
    return parse_online(text) if code == 0 else None


SERVICES = {    # the well-known doors that get one knock each
    22: "Remote login (SSH)", 80: "Web page", 443: "Secure web page", 445: "File sharing", 554: "Video stream",
    631: "Printing", 1400: "Sonos", 3389: "Remote desktop", 5900: "Screen sharing", 7000: "AirPlay",
    8009: "Chromecast", 8060: "Roku", 8080: "Web page on port 8080", 9100: "Printing", 62078: "iPhone or iPad sync",
}
# "Check more ports" (only when a person asks, never in background checks): about 100 well-known TCP doors,
# the 15 above included, knocked in port order, PORT_GAP apart like every port check.
MORE_SERVICES = dict(sorted({
    **SERVICES,
    21: "File transfer (FTP)", 23: "Remote login (Telnet)", 25: "Mail sending (SMTP)", 53: "Name server (DNS)",
    81: "Web page on port 81", 88: "Sign-in server (Kerberos)", 110: "Mail (POP3)", 111: "Remote calls (RPC)",
    135: "Windows remote calls", 139: "Old file sharing (NetBIOS)", 143: "Mail (IMAP)", 389: "Directory (LDAP)",
    465: "Secure mail sending", 502: "Machine control (Modbus)", 515: "Printing (LPD)", 548: "Apple file sharing",
    587: "Mail sending", 636: "Secure directory (LDAPS)", 853: "Private name server (DNS over TLS)",
    873: "File sync (rsync)", 990: "Secure file transfer (FTPS)", 993: "Secure mail (IMAP)", 995: "Secure mail (POP3)",
    1080: "Proxy (SOCKS)", 1194: "VPN (OpenVPN)", 1433: "Database (SQL Server)", 1521: "Database (Oracle)",
    1723: "VPN (PPTP)", 1883: "Smart home messages (MQTT)", 1935: "Live video (RTMP)", 2049: "File sharing (NFS)",
    2222: "Remote login on port 2222", 2375: "Docker, without a password", 2376: "Docker", 2869: "Media sharing (UPnP)",
    3000: "Web app on port 3000", 3001: "Web app on port 3001", 3128: "Proxy (Squid)", 3260: "Disk sharing (iSCSI)",
    3306: "Database (MySQL)", 3478: "Calls (STUN)", 3689: "Music sharing (iTunes)", 4070: "Spotify Connect",
    5000: "Web page on port 5000", 5001: "Secure web page on port 5001", 5060: "Phone calls (SIP)", 5222: "Chat (XMPP)",
    5357: "Windows device discovery", 5432: "Database (PostgreSQL)", 5555: "Android debugging", 5672: "Message queue (AMQP)",
    5800: "Screen sharing in the browser", 5985: "Windows remote control", 6000: "Remote display (X11)",
    6379: "Database (Redis)", 6443: "Kubernetes", 6466: "Android TV remote", 6600: "Music player (MPD)",
    6668: "Smart plug (Tuya)", 7547: "Router remote management (TR-069)", 8000: "Web page on port 8000",
    8001: "Samsung TV control", 8002: "Samsung TV control (secure)", 8008: "Cast device", 8081: "Web page on port 8081",
    8086: "Database (InfluxDB)", 8088: "Web page on port 8088", 8096: "Media server (Jellyfin or Emby)",
    8123: "Home Assistant", 8291: "MikroTik router (Winbox)", 8384: "File sync (Syncthing)",
    8443: "Secure web page on port 8443", 8554: "Video stream on port 8554", 8581: "Homebridge",
    8728: "MikroTik router (API)", 8880: "Web page on port 8880", 8883: "Secure smart home messages (MQTT)",
    8888: "Web page on port 8888", 9000: "Web page on port 9000", 9090: "Web page on port 9090",
    9091: "Downloads (Transmission)", 9200: "Search database (Elasticsearch)", 9443: "Secure web page on port 9443",
    10000: "Server admin (Webmin)", 10001: "Ubiquiti device", 11211: "Cache (Memcached)", 32400: "Media server (Plex)",
    49152: "Device control (UPnP)", 51827: "HomeKit accessory",
}.items()))
# Where a found port is a web page a person can open: the first of these found is the device's "Web page".
WEB_PAGES = ((80, "http://{}/"), (443, "https://{}/"), (8080, "http://{}:8080/"), (8443, "https://{}:8443/"),
             (8123, "http://{}:8123/"), (5000, "http://{}:5000/"), (5001, "https://{}:5001/"), (32400, "http://{}:32400/web/"),
             (8096, "http://{}:8096/"), (8581, "http://{}:8581/"), (8384, "http://{}:8384/"), (9443, "https://{}:9443/"),
             (81, "http://{}:81/"), (3000, "http://{}:3000/"), (3001, "http://{}:3001/"), (5800, "http://{}:5800/"),
             (8000, "http://{}:8000/"), (8081, "http://{}:8081/"), (8088, "http://{}:8088/"), (8880, "http://{}:8880/"),
             (8888, "http://{}:8888/"), (9000, "http://{}:9000/"), (9090, "http://{}:9090/"), (10000, "https://{}:10000/"))
# A scan knocks at most these two (phones and web pages answer them) and only on devices that ignore ping:
# a burst of knocks on many ports looks like an attack to security software on the device.
QUICK_PORTS = (62078, 80)
PORT_GAP = 1.2          # a port check knocks one port at a time, this many seconds apart, for the same reason


def knock(ip, port, timeout=0.6):
    """Try one TCP connection. Returns ('open' | 'closed', ms taken); 'closed' means the device
    was there to say no. Silence returns (None, None)."""
    started = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            state = "open"
    except ConnectionRefusedError:
        state = "closed"
    except (OSError, ValueError):
        return None, None
    return state, round((time.perf_counter() - started) * 1000, 1)


def ping(ip):
    """Ping an address once."""
    if SYSTEM == "Windows":
        cmd = ["ping", "-n", "1", "-w", "900", ip]
    elif SYSTEM == "Linux":
        cmd = ["ping", "-n", "-c", "1", "-W", "1", ip]
    else:                                         # macOS and the BSDs count -W in milliseconds
        cmd = ["ping", "-n", "-c", "1", "-W", "900", "-t", "2", ip]
    return parse_ping(*run(cmd, timeout=5))


def nudge(addresses):
    """Send one empty UDP packet to each address. Nothing needs to answer it: sending is enough
    to make the operating system look up the hardware address of whoever lives there."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            for ip in addresses:
                try:
                    sock.sendto(b"", (ip, 9))
                except OSError:
                    pass
    except OSError:
        pass


def parse_arp(text):
    """Any ARP listing (`arp -a`, `arp -an`, /proc/net/arp) -> {ip: mac}."""
    table = {}
    for line in text.splitlines():
        ip, mac = re.search(IPV4, line), MAC_RE.search(line)
        if ip and mac and "incomplete" not in line.lower():
            table[ip.group(0)] = norm_mac(mac.group(1))
    return table


def neighbours(net):
    """Devices on `net` whose hardware address this computer currently knows: {ip: mac}."""
    text = ""
    if SYSTEM == "Linux":
        try:
            text = Path("/proc/net/arp").read_text()
        except OSError:
            pass
    if not text:
        text = run(["arp", "-a"] if SYSTEM == "Windows" else ["arp", "-an"])[1]
    edges = (net.network_address, net.broadcast_address) if net.prefixlen < 31 else ()
    found = {}
    for ip, mac in parse_arp(text).items():
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if address in net and address not in edges and is_device_mac(mac):
            found[ip] = mac
    return found


def worker_count():
    """How many pings to run at once. macOS allows few open files by default, so raise that first."""
    if SYSTEM == "Windows":
        return 96
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = 2048 if hard == resource.RLIM_INFINITY else min(hard, 2048)
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
            soft = want
        return 96 if soft >= 1024 else 40
    except (ImportError, ValueError, OSError):
        return 40


# ---- limited data: mobile data, a phone hotspot or a capped plan (updates don't download by themselves then) ----
COST_SCRIPT = ("$p = [Windows.Networking.Connectivity.NetworkInformation, Windows.Networking.Connectivity, ContentType = WindowsRuntime]"
               "::GetInternetConnectionProfile(); if ($p) { $c = $p.GetConnectionCost();"
               "\"$($c.NetworkCostType) $($c.Roaming) $($c.OverDataLimit) $($c.BackgroundDataUsageRestricted)\" }")
METERED_RE = re.compile(r"GENERAL\.METERED:\s*(\w+)")
HOTSPOT = ipaddress.ip_network("172.20.10.0/28")  # the addresses an iPhone hotspot gives out
LIMITED_FOR = 600                                 # the system's answer is kept this many seconds
_limited = {"at": None, "answer": (None, "")}


def parse_cost(text):
    """Windows' connection cost ("Unrestricted False False False") -> True when the data is limited, None when unknown."""
    words = text.split()
    if len(words) < 4:
        return None
    return words[0].lower() in ("fixed", "variable") or any(word.lower() == "true" for word in words[1:4])


def parse_metered(text):
    """NetworkManager's GENERAL.METERED ("yes", "yes (guessed)", "no", "unknown") -> True, False or None."""
    found = METERED_RE.search(text)
    return None if not found or found.group(1) == "unknown" else found.group(1) == "yes"


def limited():
    """(True/False/None, where the answer came from): whether this computer's internet connection has limited
    data, as the system knows it. None: the system doesn't say. Asked at most every 10 minutes."""
    now = time.monotonic()
    if _limited["at"] is not None and now - _limited["at"] < LIMITED_FOR:
        return _limited["answer"]
    if SYSTEM == "Windows":
        answer = parse_cost(run(["powershell", "-NoProfile", "-NonInteractive", "-Command", COST_SCRIPT], timeout=10)[1]), "Windows"
    elif SYSTEM == "Linux":
        device = next((name for name, dest, _, mask in linux_routes() if not int(dest) and not int(mask)), "")
        text = run(["nmcli", "-t", "-f", "GENERAL.METERED", "device", "show", device])[1] if device else ""
        answer = parse_metered(text), "NetworkManager"
    else:                                         # macOS keeps Low Data Mode in its Network framework only
        ip = local_ip()
        answer = (True if ip and ipaddress.ip_address(ip) in HOTSPOT else None), "macOS"
    _limited.update(at=now, answer=answer)
    return answer
