<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Alerts and notifications

ClarityNet can notify you when a new device joins, a watched device joins or leaves, an important device like your
NAS goes offline, or the internet goes down. Everything is in Settings > **Alerts**.

Contents: [Phone alerts in 2 minutes](#phone-alerts-in-2-minutes) | [Alert channels](#alert-channels) |
[Alert types](#alert-types) | [Important devices](#important-devices) | [Grouping and quiet hours](#grouping-and-quiet-hours) |
[Links in alerts](#links-in-alerts) | [Webhook format](#webhook-format)

## Phone alerts in 2 minutes

With [ntfy](https://ntfy.sh), a free phone app:

1. Install ntfy on your phone (App Store or Google Play).
2. In ClarityNet: Settings > Alerts > **Add a channel** > **ntfy**.
3. Scan the QR code with your phone's camera (or open the link on it) to subscribe. Keep the long random topic
   name: anyone who knows a topic on ntfy.sh can read it.
4. Choose **Send a test**. Your phone shows it in a few seconds.

<img src="phone-alerts.png" alt="Adding ntfy on a phone: the QR code to subscribe" width="300">

## Alert channels

**Send alerts to** lists the channels. **This computer** shows desktop notifications (not in server mode). Each channel has
**Send a test**, and its form says how to get what it needs.

| Channel | What you need |
|---|---|
| ntfy | Nothing: ClarityNet creates the topic. Your own ntfy server works too (change the server address) |
| Pushover | Your user key and an app token |
| Gotify | Your server's address and an app token |
| Telegram | A bot token from @BotFather and the chat ID |
| Discord, Slack, Microsoft Teams | The channel's webhook or workflow address |
| Email | Your mail server, with STARTTLS (port 587) or SSL (465). Gmail and Outlook need an app password |
| Webhook | Any address that takes JSON, for Home Assistant, n8n and others ([format](#webhook-format)) |

ntfy **Access token** (optional): only for a protected topic, on your own ntfy server with sign-in or a reserved
topic on ntfy.sh. Make one in ntfy under Account > Access tokens (or `ntfy token add` on your server); it starts with
`tk_`. See ntfy's [access tokens](https://docs.ntfy.sh/config/#access-tokens). Your own ntfy server: change **Server**
to its address, like `https://ntfy.example.com`.

Each channel takes **All alerts** or **Only important** (important devices, the internet and scan problems).
Sending never delays a scan: each alert is tried 3 times, and the channel shows the last problem. Tokens,
passwords and webhook addresses stay in `secrets.json` in the data folder; the page shows only their last 4
characters, and they never go into logs, saved reports or backups.

## Alert types

**Notify me when** has one switch for each:

| Event | Default |
|---|---|
| A new device joins | On |
| A watched device joins or leaves (turn on **Alert when it joins or leaves** in a device) | On |
| An important device is offline for longer than the time you set, and when it is back | On |
| The internet stops answering (2 checks in a row; needs the internet check), and when it is back | On |
| Scans keep failing (3 in a row), and when they work again | On in server mode |
| A known device gets a new address | Off |
| Someone signs in from a new device (server mode) | Off |
| A new ClarityNet version is out (a security fix always alerts) | Off |

**Which networks** chooses the networks that send device alerts (each network has its own bell).

## Important devices

For devices that should always be on, like a NAS, camera or printer: open the device, turn on **Important** and pick
5, 15 or 60 minutes. You get "NAS is offline" once it is gone that long, and "NAS is back online" with how long it
was gone. Each important device also shows its **Uptime** (last 24 hours and 7 days, and its last outages), and
Insights shows them all in one card.

## Grouping and quiet hours

For every channel, and for desktop notifications too:

- Everything one scan finds comes as one message ("3 new devices: Galaxy-Tab, iPhone, Unknown (Espressif)").
- At most 10 messages an hour per channel. Then one "More alerts held back", and the rest wait for the summary.
- **Quiet hours** (for example 23:00 to 07:00): nothing is sent. When they end, each channel gets one message with what
  happened. With **New devices still alert** on, unknown devices are still sent at once.
- **Daily summary** at a time you pick: devices seen, new devices, outages and internet downtime.

Times follow the clock of the computer that runs ClarityNet (Docker: set `TZ`).

## Links in alerts

Tapping an alert opens the dashboard at the right place (after sign-in, in server mode):

- one device: that device;
- several new devices: the New list, where **Mark as known** does them all;
- a new sign-in: Settings > Security > **Signed in**, where you can sign that device out.

In ntfy, an alert about one new device also has **It's mine**: it marks the device as known without opening
anything (server mode; each button works once, for 24 hours). **Dashboard address for links** (under Send alerts
to) sets the address links use. Use one your phone can open: at home, or over a VPN.

## Webhook format

ClarityNet sends JSON with `POST`:

```json
{"event": "joined", "time": "2026-12-11T14:05:00Z", "level": "normal",
 "device": {"key": "9a:be:07:c3:11:f0", "name": "Galaxy-Tab-S9", "ip": "192.168.1.71",
            "mac": "9a:be:07:c3:11:f0", "maker": "", "kind": "phone"},
 "link": "http://192.168.1.20:8765/#device=9a:be:07:c3:11:f0"}
```

| `event` | Extra fields |
|---|---|
| `joined`, `back`, `left` | Several new devices at once add `devices` and `count` |
| `offline`, `online` (important devices) | `since`, and `gone` in seconds |
| `address` | `was` (the old address) |
| `internet_down`, `internet_back` | `device` is `null` |
| `scans_failing`, `scans_ok` | `text`; `device` is `null` |
| `update` | `version`; `device` is `null` |
| `signin` | `signin`: `{"device", "address"}`; `device` is `null` |
| `group` | Several alerts of one scan, each in `alerts` |
| `held_back` | The hourly limit was reached |
| `summary` | `title`, `text`, and `alerts`, `more` or `day`: the end of quiet hours, or the daily summary |
| `test` | From **Send a test** |

`level` is `normal` or `important`. With a secret, the header `X-ClarityNet-Signature: sha256=<hex>` holds an
HMAC-SHA256 of the body made with that secret. [How to check it](api.md#check-a-webhook-signature).
