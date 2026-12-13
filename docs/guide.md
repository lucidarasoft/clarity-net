<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Install and use ClarityNet

Contents: [Install](#install) | [Use](#use) | [Commands](#commands) | [Updates](#updates) | [Your data](#your-data) |
[Good to know](#good-to-know) | [Downloads](#downloads)

For server mode (24/7 monitoring) on a Raspberry Pi, NAS or server, see the [server guide](server.md).

## Install

**Windows:** download `ClarityNet-Setup-<version>.exe` from the
[latest release](https://github.com/lucidarasoft/clarity-net/releases/latest) and run it. It needs no administrator
rights. It offers to let ClarityNet through the firewall: only that step asks for
administrator approval, and the install finishes either way. Windows SmartScreen may warn that it doesn't know the
installer yet: choose **More info**, then **Run anyway**.

**Any system with Python 3.8 or newer** (Windows, macOS, Linux):

```
pipx install claritynet
claritynet
```

No pipx? `pip install claritynet` works too.

**macOS:** there is no Mac app; use the lines above (`brew install pipx` gives you pipx). If macOS asks whether your
terminal may find devices on your local network, choose **Allow**. `claritynet --startup on` starts it when you sign
in, and `sudo claritynet --service on` runs it in server mode, 24/7 from every boot (see the [server guide](server.md#windows-or-mac-at-boot)).

**Single file, no install:** download `claritynet.pyz` from the
[latest release](https://github.com/lucidarasoft/clarity-net/releases/latest/download/claritynet.pyz) and run
`python claritynet.pyz`.

**From the source code:** `git clone https://github.com/lucidarasoft/clarity-net`, then `python run.py`.

To try a demo with sample devices first, add `--demo`. Only scan networks you own or have permission to scan.

## Use

The dashboard opens in your browser. The program keeps scanning while it runs; the page only shows what it finds.

- **Top bar:** the network you are on, **Scan now**, **Export** (a report `.html` or a spreadsheet `.csv`) and
  **Settings** (the gear).
- **Devices:** the radar and the list. Click a device for its details, history, ping, Wake-on-LAN and its services.
- **New devices:** **Who's this?** shows them one by one to name. Not sure which one it is? **Find a device**: turn
  that device's Wi-Fi off and on, and ClarityNet points to it.
- **Insights:** devices online by hour, the last 7 days, the most online devices and the uptime of important ones.
- **Activity:** a searchable list of devices that joined, came back and left.

**Quiet or gone?** A phone that sleeps and misses a scan is not gone: it shows as **Quiet** ("Not seen 5 min").
Only after **Gone after** (Settings > Scanning, 10 minutes by default, and at least two scans) does Activity say it
left, at the time it was last seen.

**Starting it again** while ClarityNet runs opens the dashboard of the copy that runs; it does not start a second
copy. To stop ClarityNet: Settings > **Quit ClarityNet**.

**Windows tray icon:** hover for the device count, click to open the page, right-click for **Scan now** or **Quit
ClarityNet**. A small orange dot means new devices joined.

## Commands

| Command | What it does |
|---|---|
| `claritynet` | Scan and open the dashboard |
| `claritynet --demo` | Try a demo with sample devices |
| `claritynet --every 5` | Scan every 5 minutes in the background (1, 5 or 15; 0 is off) |
| `claritynet --startup on` | Start quietly when you sign in (`off` to stop) |
| `claritynet --internet cloudflare` | Also ping the internet with each scan (`google`, an IP address, or `off`) |
| `claritynet --save report.html` | Scan once and save a report file |
| `claritynet --port 9000` | Another port for the dashboard (default 8765) |
| `claritynet --subnet 192.168.1.0/24` | Scan this range (useful when a VPN is on) |
| `claritynet --data /srv/claritynet` | Keep the data in this folder |
| `claritynet --restore backup.json` | Load a backup (Settings > Data and backup > Download backup); `--replace` to replace everything |
| `claritynet --update` | Check for a new version now and install it |
| `claritynet --updates off` | Don't install updates automatically; only notify me |
| `claritynet --no-update-check` | Never ask GitHub for a new version |
| `claritynet --quit` | Stop the running copy, after it saves |
| `claritynet --server` | Server mode: run 24/7 and open it from other devices: see the [server guide](server.md) |
| `claritynet --help` | Every option, with its `CLARITYNET_` variable |

## Updates

Once a day ClarityNet checks GitHub, where its releases are, for a new version. It sends no device names
and no ID. With **Automatic updates** on (Settings > About and updates, the default), it installs a new version
while the page is closed, starts again in a few seconds, and says "ClarityNet updated". Off: it notifies you, and you
choose **Update** or **Later**.

Every update is signed by LucidaraSoft. ClarityNet checks the signature, size and checksum before it installs
anything, and keeps a copy of your data from before. A new version reaches all users over one to two days, so a bad
release can be stopped early. Important fixes come at once.

| Installed with | How it updates |
|---|---|
| The Windows installer | Automatically. An install for everyone asks for administrator approval |
| The single file (`.pyz`), or `pip` in your own environment | Automatically, in the same place |
| `pipx`, `uv tool` or your system's Python | Settings shows the command, like `pipx upgrade claritynet` |
| The Linux service, Docker, the Home Assistant add-on | See [Updates in the server guide](server.md#updates) |
| A source checkout | `git pull` |

On mobile data or a phone hotspot (your system says the connection is limited, or you turned on **Limited data**
for that network in Settings > Networks), updates wait until you choose **Download anyway**.

## Your data

ClarityNet keeps all its data in one folder: `%LOCALAPPDATA%\claritynet` (Windows), `~/Library/Caches/claritynet` (macOS),
`~/.cache/claritynet` (Linux), or the folder you chose with `--data`. Settings > Data and backup shows the exact
place, makes a backup and restores one. Names, groups and notes are kept. Short visits by devices nobody named are
dropped a day after they leave, so the file stays small.

## Good to know

- **Firewall.** If Windows or macOS asks whether Python (or ClarityNet) may use the network, choose **Allow**. Then
  ClarityNet can hear the names devices give when they join.
- **Linux:** hearing those names needs administrator rights. Everything else works without them.
- **Port checks.** To show what a device offers, ClarityNet checks a few common ports, one at a time.
  Security software on other devices may still call this a scan, so port checks start off on new networks (your
  first network is usually home, so it starts on there). Choose per network in Settings > Networks.
  **Check more ports** (in a device's Services) checks about 100 ports, only when you press it. Only check devices
  you own.
- **Maker names** come from a list of about 1.4 MB, downloaded once when you turn it on (Settings > Scanning).
- **Works offline.** The dashboard and saved reports load nothing from other sites.

## Downloads

Every release on the [Releases page](https://github.com/lucidarasoft/clarity-net/releases/latest) has:

| File | For |
|---|---|
| `ClarityNet-Setup-<version>.exe` | Windows installer: the app, a Start menu entry and an uninstaller |
| `claritynet-<version>.pyz` | Single file, no install: `python claritynet-<version>.pyz` |
| `claritynet.pyz` | The same file under a name that never changes ([always the newest](https://github.com/lucidarasoft/clarity-net/releases/latest/download/claritynet.pyz)) |
| `claritynet-<version>-py3-none-any.whl` | Installing with pip, offline |
| `claritynet-<version>.tar.gz` | The source code |
| `claritynet-update.json` and `.sig` | What ClarityNet reads to update itself: the files, their checksums and LucidaraSoft's signature |

The release and Settings > About and updates show the same build ID. The Docker image
`ghcr.io/lucidarasoft/claritynet` comes with every release, tagged with its version (`1.1.3`), `1.1`, `1` and
`latest`, for `linux/amd64`, `linux/arm64` and `linux/arm/v7`, signed with cosign
([how to check](server.md#docker)).
