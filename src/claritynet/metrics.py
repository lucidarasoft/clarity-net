# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""/metrics for Prometheus: counts and answer times in the Prometheus text format (version 0.0.4), made from numbers
ClarityNet already has. Only devices a person set up (named, known, watched or important) get their own series, so
visitors in a cafe never grow the list."""

STATES = ("online", "quiet", "away", "new")       # as the page's filters count them (list.js FILTERS)


def escape(value):
    """A label value: backslash, double quote and line break written as \\\\, \\" and \\n."""
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def labels(**pairs):
    return "{" + ",".join(f'{name}="{escape(value)}"' for name, value in pairs.items()) + "}" if pairs else ""


def number(value):
    """A sample value: whole numbers without ".0", the rest as Python writes floats (Prometheus reads both)."""
    return str(int(value)) if float(value).is_integer() else repr(float(value))


def set_up(device):
    """A person named, marked, watched or chose as important this device (this server and the router count as known)."""
    return bool(device["label"] or device["known"] or device["watch"] or device["important"])


def state_of(device):
    return "away" if device["away"] else "online" if device["responding"] else "quiet"


def render(snapshot, counters):
    """The text Prometheus reads. `snapshot`: Scanner.snapshot() of the network scanned now. `counters`:
    {"scan_seconds": the last scan's time or None, "scans_failed": failed scans since start, "alerts": {(channel kind,
    "sent" | "failed"): count}} (Scanner.counters)."""
    out = []

    def metric(name, kind, about, samples):
        out.extend((f"# HELP {name} {about}", f"# TYPE {name} {kind}"))
        out.extend(f"{name}{labels(**pairs)} {number(value)}" for pairs, value in samples if value is not None)

    devices = snapshot["devices"]
    counts = dict.fromkeys(STATES, 0)
    for device in devices:
        counts[state_of(device)] += 1
        counts["new"] += bool(device["new"])
    mine = sorted((d for d in devices if set_up(d)), key=lambda d: d["key"])
    each = [({"key": d["key"], "name": d["name"], "kind": d["kind"]}, d) for d in mine]
    internet = snapshot.get("internet") or {}
    metric("claritynet_devices", "gauge", "Devices in the list by state (new devices also count in their state).",
           [({"state": state}, counts[state]) for state in STATES])
    metric("claritynet_device_up", "gauge", "1 when the device was in the last scan, else 0 (set-up devices only).",
           [(pairs, int(not (d["away"] or d["missing"]))) for pairs, d in each])
    metric("claritynet_device_answer_ms", "gauge", "How fast the device answered in the last scan, in milliseconds.",
           [(pairs, d["ms"]) for pairs, d in each])
    metric("claritynet_internet_answer_ms", "gauge", "How fast the internet check answered in the last scan, in milliseconds.",
           [({}, internet.get("ms"))])
    metric("claritynet_scan_seconds", "gauge", "How long the last scan took, in seconds.", [({}, counters.get("scan_seconds"))])
    metric("claritynet_last_scan_timestamp_seconds", "gauge", "When the last scan ended, in seconds since 1970.",
           [({}, snapshot.get("finished"))])
    metric("claritynet_scans_failed_total", "counter", "Scans that failed since ClarityNet started.",
           [({}, counters.get("scans_failed", 0))])
    metric("claritynet_alerts_sent_total", "counter", "Alerts handed to each kind of alert channel since ClarityNet started, by result.",
           [({"channel": channel, "result": result}, count) for (channel, result), count in sorted(counters.get("alerts", {}).items())])
    metric("claritynet_build_info", "gauge", "The ClarityNet version and build that runs (always 1).",
           [({"version": snapshot.get("version", ""), "build": snapshot.get("build", "")}, 1)])
    return "\n".join(out) + "\n"
