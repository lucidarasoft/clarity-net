<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# ClarityNet API for apps and scripts

Home Assistant, Prometheus or your own scripts can read ClarityNet in server mode (`--server`) with an **access
token**, without your password. The `/api/v1` answers below keep their field names: new fields may come, none goes
away or changes meaning within version 1.

## Make a token

1. Open Settings (the gear) > Security > **Access tokens** > **New token**.
2. Give it a name (for example `Home Assistant`), choose what it can do and when it ends:
   - **Read only** (usual): it can read devices and events.
   - **Read and change**: it can also use the dashboard's own change requests (scan now, rename a device, settings).
   - Ends after 30 days, 90 days, 1 year, or never.
3. Copy the token now (it starts with `cn_`). It is shown only once; ClarityNet keeps only a scrambled form
   (SHA-256), so nobody can read it back. Lost it? Remove it and make a new one.

Send it in every request as `Authorization: Bearer cn_...`. Settings shows each token's last use; **Remove** stops
that program at once. A token can never change the password, see sign-ins or make tokens.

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
| `online` | Seen in the last scan |
| `last_seen` | When it was last seen (seconds since 1970, UTC), or `null` |
| `known` | You marked it as known (this server and the router always are) |
| `watched` | You asked to hear when it comes or goes |
| `important` | Minutes it may be offline before an alert (5, 15 or 60), or `0` when it is not important |

The list is the network ClarityNet scans now, devices that left included (`"online": false`).

## Read events

```
curl -H "Authorization: Bearer cn_..." "http://192.168.1.20:8765/api/v1/events?since=1767225600"
```

```json
{"events": [
  {"time": 1767225731.2, "key": "a4:83:e7:3b:77:10", "name": "studio-macbook", "event": "back"}
]}
```

Devices that joined (`joined`), came back (`back`) or left (`left`), and important devices offline (`offline`) or back
(`online`), after `since` (seconds since 1970), oldest first. Events about the network itself have `"key": ""` and
`"name": ""`: the internet check stopped or started answering (`internet_down`, `internet_back`), scans keep failing or
work again (`scans_failing`, `scans_ok`).
`since` is needed. To ask only for new ones, send the `time` of the last event you got.

## Answers

| Status | When |
|---|---|
| 200 | It worked |
| 400 | Something in the request is wrong (for example no `since`); `{"error": "..."}` says what |
| 401 | No token, a wrong one, or one that was removed or ended |
| 403 | The token can't do that (a read-only token asked for a change, or any token asked for the owner's settings) |
| 429 | Too many wrong tokens from this address: wait the seconds in `Retry-After` |

Wrong tokens count like wrong passwords, from that address only. Only devices on your home network get an answer
(see `--allow-from` in the [server guide](server.md)). With HTTPS on, use `https://`.

## Home Assistant example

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
