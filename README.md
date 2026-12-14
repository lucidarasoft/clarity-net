<h1 align="center"><img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/src/claritynet/web/icon-192.png" alt="" width="36" align="absmiddle"> ClarityNet</h1>
<p align="center">
  <b>See every device on your network, and know which one is which.</b>
</p>
<p align="center">
  <a href="https://github.com/lucidarasoft/clarity-net/releases/latest"><img src="https://img.shields.io/github/v/release/lucidarasoft/clarity-net?label=release" alt="Latest release"></a>
  <a href="https://pypi.org/project/claritynet/"><img src="https://img.shields.io/pypi/v/claritynet" alt="PyPI"></a>
  <a href="https://pypi.org/project/claritynet/"><img src="https://img.shields.io/badge/python-3.8%2B-blue" alt="Python 3.8 or newer"></a>
  <a href="https://github.com/lucidarasoft/clarity-net/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://github.com/lucidarasoft/clarity-net/actions/workflows/release.yml"><img src="https://github.com/lucidarasoft/clarity-net/actions/workflows/release.yml/badge.svg?branch=main" alt="Tests and release"></a>
</p>
<p align="center">
  ClarityNet scans your home or office network and shows every phone, computer and smart device in a live dashboard.<br>
  It helps you name each device, and it can alert you when a new device joins.<br>
  It is free and open source, and it needs no account and no cloud. Your device list is stored only on your computer or server.
</p>
<h3 align="center">
  <a href="#windows">Windows</a> ·
  <a href="#macos">macOS</a> ·
  <a href="#linux">Linux</a> ·
  <a href="#docker">Docker</a> ·
  <a href="#home-assistant">Home Assistant</a> ·
  <a href="#documentation">Docs</a>
</h3>
<p align="center">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/dashboard.png" alt="The ClarityNet dashboard: a radar of devices and the device list" width="72%">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/find-it.png" alt="Find a device on a phone: a tablet was found and named" width="25%">
</p>

## Install

### Windows

Download `ClarityNet-Setup-<version>.exe` from the
**[latest release](https://github.com/lucidarasoft/clarity-net/releases/latest)** and run it. No administrator rights
needed. For 24/7 monitoring, tick **Server mode** in the installer, or turn it on later in Settings > General > **Server mode**.
ClarityNet then starts each time the computer starts, and you can open it from other devices. The installer also adds
the `claritynet` command for terminals.

### macOS

There is no Mac app. Install ClarityNet with Python 3.8 or newer and [pipx](https://pipx.pypa.io) (`brew install pipx`),
or with `pip install claritynet`.

```
pipx install claritynet
claritynet
```

`claritynet --startup on` starts it when you sign in. `sudo claritynet --service on` runs it in server mode: it then
starts each time the Mac starts, before anyone signs in.

### Linux

On a Linux desktop, install it the same way as on macOS: `pipx install claritynet`, then `claritynet`. Server mode is a
systemd service that starts each time the computer starts:

```
sudo pipx install --global claritynet
sudo claritynet --service on
journalctl -u claritynet
```

The log shows the address and a one-time setup code. Open the address on any device at home, type the code and choose a password.

### Docker

Run ClarityNet 24/7 on a Raspberry Pi, NAS or Linux server:

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
docker logs claritynet
```

The log shows the address and a one-time setup code. Open the address on any device at home, type the code and choose a password.
A browser on the server itself needs no code: open `http://127.0.0.1:8765` there.

### Home Assistant

Settings > Add-ons > Add-on store > menu (three dots) > Repositories, add
`https://github.com/lucidarasoft/clarity-net#home-assistant`, then install **ClarityNet**.

For more ways to install (single file, `pip`, NAS), see the
[install guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/guide.md#install) and the
[server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md).
To try a demo with sample devices, run `claritynet --demo`. Only scan networks you own or have permission to scan.

### Desktop app or Server mode (24/7 monitoring)

ClarityNet has two modes: the desktop app and server mode. You can change the mode later.

| | Desktop app | Server mode |
|---|---|---|
| Runs | While you are signed in (tray icon on Windows) | All the time: it starts when the computer starts, before anyone signs in |
| Open the dashboard | On this computer | On any device at home (phone, tablet, computer), or from anywhere through a VPN |
| Sign-in | Not needed, because only this computer can open it | Owner password, two-step verification (2FA), read-only family view |
| Alerts | Desktop notifications and phone alerts | Phone alerts |
| Integrations | Webhooks | Prometheus and Grafana, REST API, Home Assistant (MQTT), webhooks |
| Turn it on | The Windows installer, or `claritynet` | Settings > General > **Server mode**, the installer's **Server mode** box, `claritynet --service on`, Docker or the Home Assistant add-on |

For more, see the [server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md).

## Features

### Device discovery
- Live radar and device list, for Wi-Fi and wired devices
- Presence timeline for each device, and an activity log you can search
- Insights: devices online by hour, regular devices and visitors, uptime of important devices
- Separate history for each network (home, office, cafe), recognised by its router

### Device identification
- Device names from DHCP, mDNS, NetBIOS and UPnP, and the device maker
- **Find a device:** turn a device's Wi-Fi off and on, and ClarityNet shows which one it is
- **Who's this?** cards help you name new devices one by one
- Service detection (web page, file sharing, printing), only on networks you trust

### Alerts and notifications
- New device joins, watched device joins or leaves, important device offline, internet down
- Send to ntfy, Pushover, Gotify, Telegram, Discord, Slack, Microsoft Teams, email or a webhook
- Fewer, grouped alerts: one message per scan, quiet hours, a daily summary and an hourly limit
- Mark a new device as known from the alert (**It's mine** button in ntfy)

### Server mode (24/7 monitoring)
- Docker (amd64, arm64, 32-bit ARM), Linux service, Windows or macOS service, Home Assistant add-on
- Open the dashboard from any device at home, or from anywhere through a VPN (Tailscale, WireGuard), with a password
- Add it to your phone's home screen
- Uptime and offline alerts for important devices, such as a NAS, camera or printer

### Security and privacy
- Owner password, two-step verification (2FA), and a read-only family password
- No account, no cloud, no tracking. The dashboard and saved reports work offline
- Signed automatic updates that keep your names and history
- Backup and restore

### Low power use
- ClarityNet uses very little CPU, memory and energy.
- This means longer battery life on a laptop, and less power use on a Raspberry Pi or home server that runs all day.

## Integrations

| Integration | What you get |
|---|---|
| **Prometheus and Grafana** | Device counts, device status and response times at `/metrics`, ready for Grafana dashboards |
| **REST API** | Devices and events as JSON, with access tokens you can remove at any time |
| **Home Assistant** | An add-on, and presence over MQTT: watched devices show up as home or away, with no YAML |
| **Webhooks** | Each alert as JSON to your own address (n8n, Node-RED, Home Assistant), with an optional signature |
| **Notifications** | ntfy, Pushover, Gotify, Telegram, Discord, Slack, Microsoft Teams and email |
| **Health check** | `/healthz` for Uptime Kuma, Docker and other monitors |

Prometheus, the API and MQTT work only in [server mode](#desktop-app-or-server-mode-247-monitoring). Set them up in
Settings > **Integrations**. See
[API and integrations](https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md).

## Screenshots

<p align="center">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/insights.png" alt="Insights in the dark theme: devices online by hour, the last 7 days, most online devices and uptime" width="66%">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/phone-alerts.png" alt="Adding ntfy alerts on a phone: scan the QR code to subscribe" width="27%">
</p>

## Comparison

| | ClarityNet | [NetAlertX](https://github.com/netalertx/NetAlertX) | [WatchYourLAN](https://github.com/aceberg/WatchYourLAN) | [Fing](https://www.fing.com) |
|---|---|---|---|---|
| Open source | Yes, Apache-2.0 | Yes, GPL-3.0 | Yes, MIT | No |
| Windows and macOS | Yes (Windows installer; macOS with Python) | ? | ? | Yes |
| Docker / Linux server | Yes | Yes | Yes | Fing Agent |
| Home Assistant add-on | Yes | Yes | ? | ? |
| No account or cloud needed | Yes | Yes | Yes | Account for sync |
| Built-in sign-in with 2FA | Yes | ? | No (uses an outside sign-in tool) | ? |
| Alerts | Desktop notifications and 9 services, grouped | 80+ services (Apprise) | Many services (Shoutrrr) | In the Fing app |
| Find a device by turning its Wi-Fi off and on | Yes | ? | ? | ? |
| Several subnets or sites at once | No (one network at a time) | Yes (sync nodes) | Yes (several interfaces) | ? |
| API and Prometheus metrics | Yes | Yes | Yes | ? |
| Plugins | No | Yes | ? | ? |

This table comes from each project's own README or website. "?" means we could not confirm it, not that
it is missing. Fing is known for its device recognition, and NetAlertX for its many plugins and support for several
sites. ClarityNet aims to be easy to install on any computer, and to send few but useful alerts.

## Documentation

- [Install and use](https://github.com/lucidarasoft/clarity-net/blob/main/docs/guide.md): all install options, commands, updates, your data
- [Alerts and notifications](https://github.com/lucidarasoft/clarity-net/blob/main/docs/alerts.md): channels, alert types, quiet hours, webhooks
- [Server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md): Docker, Linux service, NAS, Home Assistant, sign-in, HTTPS, troubleshooting
- [API and integrations](https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md): access tokens, devices, events, Prometheus and Grafana, Home Assistant
- [Security](https://github.com/lucidarasoft/clarity-net/blob/main/docs/security.md): how ClarityNet protects your data

## Privacy and security

Your device list is stored only on your computer or server. ClarityNet checks GitHub once a day for a signed update.
This check sends no device names and no ID, and `--no-update-check` turns it off. Alerts go only to the channels you add.
To report a security problem privately, see [SECURITY.md](https://github.com/lucidarasoft/clarity-net/blob/main/SECURITY.md).

## Contributing

Bug reports and pull requests are welcome. Start with
[CONTRIBUTING.md](https://github.com/lucidarasoft/clarity-net/blob/main/CONTRIBUTING.md). It shows how to run ClarityNet and its tests.
Please follow the [Code of Conduct](https://github.com/lucidarasoft/clarity-net/blob/main/CODE_OF_CONDUCT.md).

## License

Apache License 2.0. See [LICENSE](https://github.com/lucidarasoft/clarity-net/blob/main/LICENSE) and
[NOTICE](https://github.com/lucidarasoft/clarity-net/blob/main/NOTICE). Copyright 2026 LucidaraSoft. *Clarity, engineered.*
