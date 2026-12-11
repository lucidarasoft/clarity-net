<p align="center">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/src/claritynet/web/icon-192.png" alt="" width="72">
</p>
<h1 align="center">ClarityNet</h1>
<p align="center">
  <b>See every device on your network, and know which one is which.</b><br>
  A private network scanner with a live dashboard. Free, open source, no account, no cloud.
</p>
<p align="center">
  <a href="https://github.com/lucidarasoft/clarity-net/releases/latest"><img src="https://img.shields.io/github/v/release/lucidarasoft/clarity-net?label=release" alt="Latest release"></a>
  <a href="https://pypi.org/project/claritynet/"><img src="https://img.shields.io/pypi/v/claritynet" alt="PyPI"></a>
  <a href="https://github.com/lucidarasoft/clarity-net/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://github.com/lucidarasoft/clarity-net/actions/workflows/release.yml"><img src="https://github.com/lucidarasoft/clarity-net/actions/workflows/release.yml/badge.svg?branch=main" alt="Tests and release"></a>
</p>
<p align="center">
  <b><a href="https://github.com/lucidarasoft/clarity-net/releases/latest">Download for Windows</a></b> ·
  <code>pipx install claritynet</code> · <a href="#get-it">Docker, Linux service, Home Assistant</a>
</p>
<p align="center">
  <a href="#features">Features</a> · <a href="#how-it-compares">Compare</a> · <a href="#guides">Guides</a> ·
  <a href="https://lucidarasoft.com">LucidaraSoft</a>
</p>
<p align="center">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/dashboard.png" alt="The ClarityNet dashboard: a radar of devices and the device list" width="72%">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/find-it.png" alt="Find it on a phone: a tablet was found and named" width="25%">
</p>

## Get it

**Windows:** download `ClarityNet-Setup-<version>.exe` from the
**[latest release](https://github.com/lucidarasoft/clarity-net/releases/latest)** and run it. No administrator rights needed.

**macOS, Linux or Windows with Python 3.8 or newer:**

```
pipx install claritynet
claritynet
```

**All day on a Raspberry Pi, NAS or Linux server, with Docker:**

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
docker logs claritynet
```

The log shows the address and a one-time setup code. Open the address on your phone and choose a password.

**All day on Linux without Docker** (a system service, starts at every boot):

```
sudo pipx install --global claritynet
sudo claritynet --service on
```

**Home Assistant OS:** Settings > Add-ons > Add-on store > menu (three dots) > Repositories, add
`https://github.com/lucidarasoft/clarity-net#home-assistant`, then install **ClarityNet**.

More ways (one file with no install, `pip`, a Windows PC or Mac at boot, NAS): the
[install guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/guide.md#install) and the
[server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md).
Try it first with made-up devices: `claritynet --demo`. Only scan networks you own or may scan.

## Features

**See your network**
- Live radar and device list, Wi-Fi or cable
- Who is home when: presence timelines and an Activity log you can search
- Insights: devices online by hour, regulars and visitors, uptime of important devices
- Each network apart (home, office, cafe), known by its router

**Know which device is which**
- Names devices give themselves (DHCP, mDNS, NetBIOS, UPnP) and the maker
- **Find it:** turn a device's Wi-Fi off and on, ClarityNet points to it
- **Who's this?** cards to name new devices one by one
- What a device offers (web page, file sharing, printing), checked slowly and only on networks you trust

**Get told**
- A new device joins, a device you watch comes or goes, an important device is offline, the internet stops
- To your phone with ntfy, Pushover, Gotify, Telegram, Discord, Slack, Microsoft Teams, email or a webhook
- Calm: one message per scan, quiet hours, a daily summary, an hourly limit
- An "It's mine" button in ntfy alerts marks a new device as known

**Run it all day**
- Docker (amd64, arm64, 32-bit ARM), Linux service, Windows or Mac at boot, Home Assistant add-on
- Owner password, two-step verification (2FA), and a view-only family password
- Open it from any phone at home; add it to the home screen
- Home Assistant (MQTT), a read API with tokens, Prometheus metrics, a health check

**Private by design**
- No account, no cloud, no tracking; the page loads nothing from the internet
- Only the Python standard library; one Windows installer with its own Python
- Signed automatic updates, with your names and history kept; backup and restore

<p align="center">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/insights.png" alt="Insights in the dark theme: devices online by hour, the last 7 days, most online devices and uptime" width="66%">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/phone-alerts.png" alt="Adding ntfy alerts on a phone: scan the QR code to subscribe" width="27%">
</p>

## How it compares

| | ClarityNet | [NetAlertX](https://github.com/netalertx/NetAlertX) | [WatchYourLAN](https://github.com/aceberg/WatchYourLAN) | [Fing](https://www.fing.com) |
|---|---|---|---|---|
| Open source | Yes, Apache-2.0 | Yes, GPL-3.0 | Yes, MIT | No |
| Windows and macOS app | Yes | ? | ? | Yes |
| Docker / Linux server | Yes | Yes | Yes | Fing Agent |
| Home Assistant add-on | Yes | Yes | ? | ? |
| Works with no account or cloud | Yes | Yes | Yes | Account for sync |
| Built-in sign-in with 2FA | Yes | ? | No (uses an outside sign-in tool) | ? |
| Alerts | 9 services, calm by design | 80+ services (Apprise) | Many services (Shoutrrr) | In the Fing app |
| Point to a device by turning its Wi-Fi off and on | Yes | ? | ? | ? |
| Several subnets or sites at once | No (one network at a time) | Yes | Yes (several interfaces) | ? |
| Plugins | No | Yes | ? | ? |
| API and Prometheus metrics | Yes | Yes | Yes | ? |

Checked in December 2026 against each project's own README or website. "?" means we could not confirm it, not that
it is missing. Fing is known for its device recognition, and NetAlertX for its many plugins and support for several
sites. ClarityNet aims to be the easiest to start on any computer, and calm to live with.

## Guides

- [Install and use](https://github.com/lucidarasoft/clarity-net/blob/main/docs/guide.md): every way to install, commands, updates, your data
- [Alerts](https://github.com/lucidarasoft/clarity-net/blob/main/docs/alerts.md): phone alerts, what they say, quiet hours, webhooks
- [Server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md): Docker, Linux service, NAS, Home Assistant, sign-in, HTTPS, problems and fixes
- [API](https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md): tokens, devices, events, Prometheus
- [Security](https://github.com/lucidarasoft/clarity-net/blob/main/docs/security.md): what ClarityNet does to keep you safe

## Privacy and security

Your device list stays on your computer or server. ClarityNet asks GitHub once a day for a signed update (no names,
no ID; `--no-update-check` stops it), and sends alerts only to the places you add.
To report a security problem privately, see [SECURITY.md](https://github.com/lucidarasoft/clarity-net/blob/main/SECURITY.md).

## Contributing

Bug reports and pull requests are welcome. Start with
[CONTRIBUTING.md](https://github.com/lucidarasoft/clarity-net/blob/main/CONTRIBUTING.md): a few commands to run it and its tests.

## License

Apache License 2.0. See [LICENSE](https://github.com/lucidarasoft/clarity-net/blob/main/LICENSE) and
[NOTICE](https://github.com/lucidarasoft/clarity-net/blob/main/NOTICE). Copyright 2026 LucidaraSoft. *Clarity, engineered.*
