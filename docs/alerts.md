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
2. In ClarityNet, open Settings > Alerts > **Add a channel** > **ntfy**.
3. Scan the QR code with your phone's camera (or open the link on it) to subscribe. Keep the long random topic
   name, because anyone who knows a topic name on ntfy.sh can read its messages.
4. Choose **Send a test**. Your phone shows it in a few seconds.

<img src="phone-alerts.png" alt="Adding ntfy on a phone: the QR code to subscribe" width="300">

## Alert channels

**Send alerts to** lists the channels. **This computer** shows desktop notifications (not available in server mode). Each channel has
**Send a test**, and its form says how to get what it needs.

| Channel | What you need |
|---|---|
| ntfy | Nothing. ClarityNet makes the topic for you. Your own ntfy server also works (change the server address) |
| Pushover | Your user key and an app token |
| Gotify | Your server's address and an app token |
| Telegram | A bot token from @BotFather and the chat ID |
| Discord, Slack, Microsoft Teams | The channel's webhook or workflow address |
| Email | Your mail server, with STARTTLS (port 587) or SSL (465). Gmail and Outlook need an app password |
| Webhook | Any address that takes JSON, for Home Assistant, n8n and others ([format](#webhook-format)) |

ntfy **Access token** (optional): you need it only for a protected topic. That is a topic on your own ntfy server with
sign-in, or a reserved topic on ntfy.sh. Make a token in ntfy under Account > Access tokens, or with `ntfy token add` on
your server. It starts with `tk_`. See ntfy's [access tokens](https://docs.ntfy.sh/config/#access-tokens). To use your
own ntfy server, change **Server** to its address, like `https://ntfy.example.com`.

Each channel takes **All alerts** or **Only important** (important devices, the internet and scan problems).
Sending never slows down a scan. ClarityNet tries each alert up to 3 times, and the channel shows the last problem.
Tokens, passwords and webhook addresses are kept in `secrets.json` in the data folder. The page shows only their last 4
characters, and they never go into logs, saved reports or backups.

## Alert types

**Notify me when** has one switch for each event:

| Event | Default |
|---|---|
| A new device joins | On |
| A watched device joins or leaves (turn on **Alert when it joins or leaves** in a device) | On |
| An important device is offline for longer than the time you set, and when it is back | On |
| The internet stops answering (2 checks in a row, with the internet check on), and when it is back | On |
| Scans keep failing (3 in a row), and when they work again | On in server mode |
| A known device gets a new address | Off |
| Someone signs in from a new device (server mode) | Off |
| A new ClarityNet version is out (a security fix always alerts) | Off |

**Which networks** chooses the networks that send device alerts (each network has its own bell).

## Important devices

For devices that should always be on, like a NAS, camera or printer: open the device, turn on **Important** and pick
5, 15 or 60 minutes. You get "NAS is offline" when it has been gone that long, and "NAS is back online" with how long it
was gone. Each important device also shows its **Uptime** (last 24 hours and 7 days, and its last outages), and
Insights shows them all in one card.

## Grouping and quiet hours

For every channel, and for desktop notifications too:

- Everything one scan finds comes as one message ("3 new devices: Galaxy-Tab, iPhone, Unknown (Espressif)").
- Each channel gets at most 10 messages an hour. After that it gets one "More alerts held back" message, and the rest
  wait for the summary.
- **Quiet hours** (for example 23:00 to 07:00): nothing is sent. When they end, each channel gets one message with what
  happened. If **New devices still alert** is on, alerts about
  unknown devices are still sent at once.
- **Daily summary** at a time you pick: devices seen, new devices, outages and internet downtime.

Times follow the clock of the computer that runs ClarityNet (in Docker, set `TZ`).

## Links in alerts

Tapping an alert opens the dashboard at the right place (after sign-in, in server mode):

- One device: that device.
- Several new devices: the New list, where **Mark as known** marks them all.
- A new sign-in: Settings > Security > **Signed in**, where you can sign that device out.

In ntfy, an alert about one new device also has an **It's mine** button. It marks the device as known without opening
the dashboard. This works in server mode, and each button works once, for 24 hours. **Dashboard address for links**
(under Send alerts to) sets the address that links use. Use an address your phone can open, at home or over a VPN.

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
| `scans_failing`, `scans_ok` | `text`, and `device` is `null` |
| `update` | `version`, and `device` is `null` |
| `signin` | `signin` (`{"device", "address"}`), and `device` is `null` |
| `group` | Several alerts of one scan, each in `alerts` |
| `held_back` | The hourly limit was reached |
| `summary` | The end of quiet hours, or the daily summary. Fields: `title`, `text`, and `alerts`, `more` or `day` |
| `test` | From **Send a test** |

`level` is `normal` or `important`. If you set a secret, the header `X-ClarityNet-Signature: sha256=<hex>` holds an
HMAC-SHA256 of the body, made with that secret. [How to check it](api.md#check-a-webhook-signature).
