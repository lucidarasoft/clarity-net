# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Turning a raw scan result into what the dashboard shows: maker, type, name, services."""

import functools
import re

from .names import short_name
from .store import KIND_NAMES
from .system import MORE_SERVICES, WEB_PAGES, is_private_mac
from .vendors import vendor_of

KIND_HINTS = tuple((kind, re.compile(hint)) for kind, hint in (   # first match wins; checked against "name maker"
    ("phone",    r"iphone|ipad|android|galaxy|pixel|oneplus|redmi|phone|tablet|\bs\d{2}\b|\bsm-[a-z]\d"),
    ("tv",       r"\btv|tv\b|roku|chromecast|bravia|firestick|fire-?tv|webos|tizen|vizio|hisense"),
    ("speaker",  r"sonos|\becho\b|homepod|google-?home|nest-?(?:mini|audio|hub)|speaker|\bbose\b|denon"),
    ("printer",  r"print|epson|brother|canon|laserjet|officejet|deskjet|lexmark|kyocera|\bbrw[0-9a-f]"),
    ("console",  r"playstation|\bps[345]\b|xbox|nintendo|steamdeck|sony interactive"),
    ("computer", r"macbook|imac|mac-?(?:mini|pro|studio)|desktop|laptop|thinkpad|surface|-pc\b|\bpc-"
                 r"|\bnas\b|synology|qnap|raspberry"),
    ("plug",     r"espressif|tuya|shelly|tasmota|\besp[-_]?[0-9a-f]|\bhue\b|signify|philips lighting|wemo"
                 r"|kasa|tapo|\bring\b|\bnest\b|camera|doorbell|thermostat|plug|bulb|lamp"),
))


@functools.lru_cache(maxsize=4096)
def hinted_kind(text):
    """The first KIND_HINTS kind that `text` ("label host maker model os", lower case) names, or "". Every poll of the
    page describes every device, and names rarely change, so the answers are kept (a few thousand at most)."""
    return next((kind for kind, hint in KIND_HINTS if hint.search(text)), "")


PORT_HINTS = ((62078, "phone"), (9100, "printer"), (631, "printer"), (8009, "tv"), (8060, "tv"), (1400, "speaker"),
              (554, "plug"), (3389, "computer"), (445, "computer"), (5900, "computer"), (22, "computer"))


def system_guess(ttl):
    """Operating systems start their replies with different counters; a rough but handy tell."""
    if not ttl:
        return ""
    return "Apple, Android or Linux" if ttl <= 64 else "Windows" if ttl <= 128 else "Network or embedded gear"


def describe(device, rec=None):
    """Add the display fields (maker, kind, name, services ...) to a raw scan result. `rec` is
    what the store remembers about the device."""
    rec = rec or {}
    maker = device.get("vendor") or vendor_of(device["mac"])
    key = device["mac"] or device["ip"]
    label = rec.get("label", "")
    device = dict(device, host=device["host"] or rec.get("host") or rec.get("dhcp", ""),   # what earlier scans learned,
                  model=device.get("model") or rec.get("model", ""))          # or the name it gave when joining
    host = short_name(device["host"])
    ports = device.get("ports", [])
    private = is_private_mac(device["mac"]) and not maker
    text = f"{label} {host} {maker} {device['model']} {rec.get('os', '')}".lower()
    router = device["gateway"] or bool(rec.get("router"))    # a router stays one after it was seen as the gateway
    if router:
        guess = "router"
    elif device["self"]:
        guess = "computer"
    else:
        guess = (hinted_kind(text)
                 or next((kind for port, kind in PORT_HINTS if port in ports), "")
                 or ("phone" if private else "unknown"))  # made-up addresses are mostly phones and tablets
    chosen = rec.get("kind") if rec.get("kind") in KIND_NAMES else ""
    # Only the router knows how each device connects. This computer is known; the rest is a guess.
    link_user = rec.get("link") if rec.get("link") in ("wifi", "cable") else ""
    if device["self"]:
        link_auto = device.get("link", "")
    elif router:
        link_auto = ""
    else:
        link_auto = "wifi" if private or (chosen or guess) in ("phone", "speaker", "plug") else ""
    name = label or host or ("Router" if router else f"{maker} device" if maker else "Unnamed device")
    known = bool(rec.get("known")) or device["self"] or router
    services, pages = {}, {port: url.format(device["ip"]) for port, url in WEB_PAGES if port in ports}
    for port in ports:
        services.setdefault(MORE_SERVICES.get(port, f"Port {port}"), port)     # a backup may hold any port
    return dict(device, vendor=maker, private=private, key=key, label=label,
                kind=chosen or guess, kind_auto=guess, kind_user=chosen,
                link=link_user or link_auto, link_auto=link_auto, link_user=link_user,
                name=name, named=bool(label or host), known=known, new=bool(rec.get("new")) and not known,
                joined=bool(device.get("joined")), away=bool(device.get("away")), missing=bool(device.get("missing")),
                note=rec.get("note", ""), watch=bool(rec.get("watch")), important=rec.get("important", 0), group=rec.get("group", ""),
                sessions=rec.get("sessions", []),
                first_seen=rec.get("first_seen"), last_seen=rec.get("last_seen"), history=rec.get("history", []),
                system=rec.get("os") or system_guess(device.get("ttl", 0)), system_said=bool(rec.get("os")),
                services=[dict(label=label, port=port, **({"url": pages[port]} if port in pages else {})) for label, port in services.items()],
                checked=rec.get("ports_at"), web=next(iter(pages.values()), ""))


def away_device(rec, missing=False):
    """A device from the store that wasn't found this time, shaped like a scan result. `missing`: not gone yet,
    only missing from the last scans (see Store.seen), so it is listed with the devices that are here."""
    return {"ip": rec.get("ip", ""), "mac": rec.get("mac", ""), "host": rec.get("host", ""), "vendor": rec.get("vendor", ""),
            "model": rec.get("model", ""), "ms": None, "ttl": 0, "via": "", "responding": False, "ports": [],
            "self": False, "gateway": False, "away": not missing, "missing": missing}
