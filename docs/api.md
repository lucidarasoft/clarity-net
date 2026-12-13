<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# API and integrations

Home Assistant, Prometheus, Grafana or your own scripts can read ClarityNet in server mode (`--server`) with an
**access token**, without your password. The `/api/v1` responses below keep their field names. New fields may be added, but within
version 1 no field is removed or changes its meaning.

## Make a token

1. Open Settings (the gear) > Integrations > API access tokens > **New token**.
2. Give it a name (for example `Home Assistant`), and choose what it can do and when it ends:
   - **Read only** (the usual choice): it can read devices and events.
   - **Read and change**: it can also use the dashboard's own change requests (scan now, rename a device, settings).
   - Ends after 30 days, 90 days, 1 year, or never.
   - Type your password. A new token gives access to your data, so ClarityNet asks for your password again.
3. Copy the token now (it starts with `cn_`). It is shown only once. ClarityNet keeps only a hash of it
   (SHA-256), so nobody can read it back. If you lose it, remove it and make a new one.

Send it in every request as `Authorization: Bearer cn_...`. Settings shows when each token was last used. **Remove** stops
that app or script at once. A token can never change the password, see sign-ins or make other tokens.

## Read devices

```
curl -H "Authorization: Bearer cn_..." http://192.168.1.20:8765/api/v1/devices
```

```json
{"devices": [
  {"key": "a4:83:e7:3b:77:10", "name": "studio-macbook", "kind": "computer", "ip": "192.168.1.23",
   "mac": "a4:83:e7:3b:77:10", "maker": "Apple", "online": true, "last_seen": 1767225600.5,
   "known": true, "watched": false, "important": 0}
]}
```

| Field | Meaning |
|---|---|
| `key` | The device's lasting ID: its hardware address, or its IP address when there is none |
| `name` | The name the dashboard shows |
| `kind` | `router`, `computer`, `phone`, `tv`, `speaker`, `printer`, `console`, `plug` or `unknown` |
| `ip`, `mac` | Its address now, and its hardware address (`""` when unknown) |
| `maker` | Who made it (`""` when unknown) |
| `online` | `true` when it was seen in the last scan |
| `last_seen` | When it was last seen (seconds since 1970, UTC), or `null` |
| `known` | `true` when you marked it as known (this server and the router are always known) |
| `watched` | `true` when **Alert when it joins or leaves** is on |
| `important` | Minutes it may be offline before an alert (5, 15 or 60), or `0` when it is not important |

The list shows the network that ClarityNet scans now. It also has the devices that left (`"online": false`).

## Read events

```
curl -H "Authorization: Bearer cn_..." "http://192.168.1.20:8765/api/v1/events?since=1767225600"
```

```json
{"events": [
  {"time": 1767225731.2, "key": "a4:83:e7:3b:77:10", "name": "studio-macbook", "event": "back"}
]}
```

The list has events after `since` (seconds since 1970), oldest first:

- devices that joined (`joined`), came back (`back`) or left (`left`)
- important devices that went offline (`offline`) or came back (`online`)
- events about the network itself, with `"key": ""` and `"name": ""`: the internet check stopped or started
  answering (`internet_down`, `internet_back`), or scans keep failing or work again (`scans_failing`, `scans_ok`)

`since` is required. To get only new events, send the `time` of the last event you got.

## Status codes

| Status | When |
|---|---|
| 200 | It worked |
| 400 | Something in the request is wrong (for example no `since`). `{"error": "..."}` says what is wrong |
| 401 | No token, a wrong one, or one that was removed or ended |
| 403 | The token cannot do that (a read-only token asked for a change, or any token asked for the owner's settings) |
| 429 | Too many wrong tokens from this address. Wait for the number of seconds in `Retry-After` |

Wrong tokens count the same as wrong passwords, for that address only. Only devices on your home network get an answer
(see `--allow-from` in the [server guide](server.md)). With HTTPS on, use `https://`.

## Prometheus metrics

`GET /metrics` gives device counts, device status and response times in the Prometheus text format, ready for
Grafana. It is off until you turn it on:

1. Open Settings > **Integrations** and turn on **Prometheus metrics**. The scrape address shows under it, with a Copy button.
2. Press **Make a token**, type your password, and copy the token. This makes a read-only token named `Prometheus` that
   is valid for 1 year. Any other token also works.
3. Add a scrape job to `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: claritynet
    scrape_interval: 60s
    authorization:
      credentials: cn_...            # or credentials_file: /etc/prometheus/claritynet-token
    static_configs:
      - targets: ["192.168.1.20:8765"]
    # scheme: https                  # with HTTPS on
```

When metrics are off, `/metrics` answers 404. Without a token, or with a wrong one, it answers 401. A session cookie is not enough.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `claritynet_devices` | gauge | `state`: `online`, `quiet`, `away`, `new` | Devices in the list by state, as the dashboard's filters count them (new devices also count in their state) |
| `claritynet_device_up` | gauge | `key`, `name`, `kind` | 1 when the device was in the last scan, else 0 |
| `claritynet_device_answer_ms` | gauge | `key`, `name`, `kind` | How fast the device answered in the last scan (missing when it did not answer) |
| `claritynet_internet_answer_ms` | gauge | | How fast the internet check answered (Settings > Scanning > Internet check on) |
| `claritynet_scan_seconds` | gauge | | How long the last scan took |
| `claritynet_last_scan_timestamp_seconds` | gauge | | When the last scan ended (seconds since 1970) |
| `claritynet_scans_failed_total` | counter | | Scans that failed since ClarityNet started |
| `claritynet_alerts_sent_total` | counter | `channel` (`ntfy`, `telegram`, ...), `result` (`sent`, `failed`) | Alerts handed to alert channels since ClarityNet started |
| `claritynet_build_info` | gauge | `version`, `build` | Always 1. The labels show the version that is running |

Only devices that you named, marked as known, watch or chose as important get their own `claritynet_device_*` series
(this server and the router are always known). So visitors never fill Prometheus. Renaming a device starts a new
series under the new name, but `key` stays the same.

**Grafana panels to start with:**

- a time series of `claritynet_devices{state="online"}`
- a state timeline of `claritynet_device_up` (legend `{{name}}`)
- `claritynet_internet_answer_ms` as a line
- a stat panel with `time() - claritynet_last_scan_timestamp_seconds` (seconds since the last scan, red above 900)

## Home Assistant example

To see whether each phone is home or away, the easier way is **Settings > Integrations > Home Assistant (MQTT)**.
Watched devices then show up as device trackers automatically ([server guide](server.md#home-assistant)). Use the API
for your own sensors.

A sensor with the number of devices online, in `configuration.yaml`:

```yaml
rest:
  - resource: http://192.168.1.20:8765/api/v1/devices
    headers:
      Authorization: !secret claritynet_token     # "Bearer cn_..." in secrets.yaml
    scan_interval: 300
    sensor:
      - name: "Devices online"
        value_template: "{{ value_json.devices | selectattr('online') | list | count }}"
```

## Python example

```python
import json, urllib.request

request = urllib.request.Request("http://192.168.1.20:8765/api/v1/devices",
                                 headers={"Authorization": "Bearer cn_..."})
with urllib.request.urlopen(request, timeout=10) as answer:
    devices = json.load(answer)["devices"]
print(sum(device["online"] for device in devices), "devices online")
```

## Check a webhook signature

A webhook channel with a **Secret** (Settings > Alerts) signs each alert. The header
`X-ClarityNet-Signature: sha256=<hex>` holds the HMAC-SHA256 of the raw body bytes, made with the secret as the key.
Make the same HMAC on your side and compare the two in constant time before you trust the alert:

```python
import hashlib, hmac

def from_claritynet(body: bytes, header: str, secret: str) -> bool:
    good = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(good, header or "")
```

Use the body exactly as it arrived, before any JSON parsing. The body format is described in
[Alerts > Webhook format](alerts.md#webhook-format).
