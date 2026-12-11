# ClarityNet

**See every device on your network, and know which one is which.**
A private network scanner with a live dashboard. Free, open source, and your device list never leaves your computer.
By [LucidaraSoft](https://lucidarasoft.com). *Clarity, engineered.*

<p>
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/dashboard.png" alt="The ClarityNet dashboard: a radar of devices and the device list" width="72%">
  <img src="https://raw.githubusercontent.com/lucidarasoft/clarity-net/main/docs/find-it.png" alt="Find it on a phone: a tablet was found and named" width="25%">
</p>

## Why ClarityNet

- **Private by design.** No account, no cloud, no tracking. Your list stays in one file on your computer.
- **Names, not numbers.** ClarityNet hears the names phones, TVs and computers give themselves.
  Still not sure? **Find it**: turn a device's Wi-Fi off and on, and ClarityNet points to it.
- **A live dashboard.** Radar, device list, who is home when, insights and an activity log you can search and filter.
- **Every network apart.** Home, office and cafe each keep their own devices, history and alerts, known by their router.
- **Quiet on networks you visit.** ClarityNet finds devices without port checks. It checks what each device offers
  (a web page, file sharing, printing) only on networks you trust, and slowly.
- **Alerts.** On your phone (ntfy), to another app (webhook) or as a desktop notice, when a new device joins,
  or a device you watch comes or goes. Calm by design: one message per scan, quiet hours and a daily summary.
- **Easy to start.** A Windows installer, or plain Python 3.8 or newer with no other software. Windows, macOS and Linux.
- **Keeps itself up to date.** New versions install while the page is closed, with all your names and history
  kept. Every update is signed by LucidaraSoft and checked before it installs. Turn it off any time.
- **Works offline.** The page loads nothing from the internet. The only downloads are the optional
  maker list (1.4 MB, once, when you ask for it) and updates (see [Updates](#updates)). Alerts go only to the
  places you add (see [Phone alerts](#phone-alerts)).

## Install

**Windows:** download `ClarityNet-Setup-<version>.exe` from the [Releases page](https://github.com/lucidarasoft/clarity-net/releases/latest) and run it.
It needs no administrator rights. It also offers to let ClarityNet through the firewall; that one step asks
for administrator approval, and the install finishes either way.

**Any system with Python 3.8 or newer:**

```
pipx install claritynet
claritynet
```

No pipx? `pip install claritynet` works too. Or download the one file (see [Downloads](#downloads)) and run
`python claritynet-<version>.pyz`. Try it first with made-up devices: `claritynet --demo`.

Only scan networks you own or have permission to scan.

## Use

The dashboard opens in your browser and the program keeps scanning while it runs.

| Command | What it does |
|---|---|
| `claritynet` | Scan and open the dashboard |
| `claritynet --demo` | Try it with made-up devices |
| `claritynet --server` | Run all day with no browser or tray, for a Raspberry Pi, NAS or always-on PC (see [Server mode](#server-mode)) |
| `claritynet --every 5` | Scan every 5 minutes in the background (1, 5 or 15; 0 is off) |
| `claritynet --internet cloudflare` | Also ping the internet with each scan (`google`, an IP address, or `off`, the default) |
| `claritynet --startup on` | Start quietly when you sign in (`off` to stop) |
| `sudo claritynet --service on` | Run in server mode from every boot, before anyone signs in (`off` to remove, `status` to check). Linux: a system service; Windows (a terminal opened as administrator, no `sudo`): a scheduled task; macOS: a LaunchDaemon |
| `claritynet --restore backup.json` | Load a backup from Settings > Data and backup > Download backup (`--replace` to replace everything) |
| `claritynet --save report.html` | Scan once and save a report file |
| `claritynet --port 9000` | Use another port for the dashboard (the default is 8765) |
| `claritynet --data /srv/claritynet` | Keep the data in this folder instead of the usual one |
| `claritynet --subnet 192.168.1.0/24` | Scan this range (useful when a VPN is on) |
| `claritynet --update` | Check for a new version now and install it |
| `claritynet --updates off` | Don't install new versions by themselves; only tell me (`on` is the default) |
| `claritynet --no-update-check` | Never ask GitHub for a new version |
| `claritynet --help` | Show all options |

Run the same command again to open the page: only one copy runs at a time.
To stop it, click **Quit** in Settings (the gear).

On Windows, ClarityNet also has an icon in the taskbar's notification area. Hover it for the device count,
click it to open the page, right-click it to scan now or quit. A small orange dot on it means new devices joined.

A phone that sleeps and skips a scan is not counted as gone: it shows as **Quiet** with "Not seen 5 min". Only after
it is missing for longer than **Gone after** (Settings, 10 minutes by default, and at least two scans) does Activity say
it left, at the time it was last seen.

## Run it all day

On a Raspberry Pi, NAS or Linux server with Docker, one command starts ClarityNet and keeps it running:

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
```

Then `docker logs claritynet` shows the address and a setup code: open the address on your phone and choose your
password. Set `TZ` to your time zone (for example `Asia/Colombo`). Prefer compose? Use [compose.yaml](https://github.com/lucidarasoft/clarity-net/blob/main/compose.yaml).
Docker needs a Linux host: Docker Desktop on Windows and macOS can't see your devices.
On Linux without Docker, `sudo claritynet --service on` does the same as a system service (installed with
`sudo pipx install --global claritynet`); `journalctl -u claritynet` shows the setup code. On an always-on Windows PC
or Mac, `claritynet --service on` (as administrator, or `sudo` on a Mac) runs it from every boot; the Windows installer
offers the same as a tick box. On Home Assistant OS, add the repository
`https://github.com/lucidarasoft/clarity-net#home-assistant` in the add-on store and open ClarityNet from the sidebar.

The **[server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md)** covers every way to run it all day: Docker, NAS (Synology, Unraid, TrueNAS),
phone alerts, opening it from outside your home with a VPN, HTTPS, problems and fixes, and updates.

## Server mode

`claritynet --server` runs ClarityNet all day on a Raspberry Pi, NAS or always-on computer: no browser window, no
tray icon and no desktop notices (send alerts to your phone instead, see [Phone alerts](#phone-alerts)). It scans every 5 minutes (1, 5 or 15; scans can't be turned off) and writes one
log line per scan, for example `2026-12-02 14:05:11  INFO  Scan done: 23 devices, 1 new (Galaxy-Tab)`. Buttons that
act on the server's own screen (Remote desktop, Files, Start at sign-in, Quit) are hidden.

**Open it from your phone or laptop.** At start the log lists the addresses to use, for example
`Dashboard: http://192.168.1.20:8765` and `Dashboard: http://raspberrypi.local:8765`; Settings > General lists them
too, each with a Copy button. Only devices on your home network get an answer (private ranges, link-local and the
100.64/10 range of VPNs like Tailscale); others get "Not allowed" and one log line an hour. `--allow-from
192.168.1.0/24` answers only that range (a comma between several; the server itself always works). The page opens
only by a name ClarityNet knows (this blocks a web attack called DNS rebinding): add your own with `--host-name
nas.home`. `--listen 127.0.0.1` keeps it on the server only (behind a reverse proxy); `--listen ::` adds IPv6. In
server mode a busy port stops the start with a message (pick another with `--port`), so bookmarks and Docker port
maps keep working. Never forward the port on your router: from outside your home, use a VPN like Tailscale or
WireGuard. On Windows, allow Python through the firewall for private networks when Windows asks.

Stop it with Ctrl+C, `claritynet --quit`, or your system's normal stop (Docker, systemd send SIGTERM). It saves
your data first. Try it with made-up devices: `claritynet --server --demo`.

**Owner password and sign-in.** Only the owner can open a server's dashboard. At the first start the log shows a
one-time setup code (`First start: open http://... and enter the setup code K7QD-3MZP`, valid 60 minutes; restart
for a new one). Open the address, enter the code and choose a password of at least 15 characters ("Suggest a
passphrase" gives four easy words). A browser on the server itself doesn't need the code. After that, each phone or
computer signs in once: "Keep me signed in" lasts 30 days from the last visit (90 at most), otherwise 12 hours.
Settings > Security changes the password (other devices are then signed out) and lists every signed-in device with
its address and last use: sign out any you don't know, or all but this one. Forgot the password? Run
`claritynet --set-password` on the server (Docker: `docker exec -it claritynet claritynet --set-password`; a Linux
service: `sudo claritynet --set-password`); every device is then signed out, also while ClarityNet runs. For Docker secrets, `--password-file FILE` (or
`CLARITYNET_PASSWORD_FILE`) sets the password when none is set yet. Only a hash of the password is kept
(`auth.json` in the data folder, scrypt), and the command line on the server (`--quit`, a second start) keeps working
without a password. The desktop version never asks for one. After 5 wrong passwords (or setup codes) in 15 minutes,
a device waits 30 seconds before the next try, then longer each time (up to 15 minutes); `--set-password` ends
every wait.

**Family view and two-step verification (2FA).** Settings > Family view gives your family a password of their own:
they see every device, its history and Insights, and can use "Ping now", with "Viewing only" in the bar, but can't
rename, forget, scan or change settings. A new family password, or turning it off, signs them out. Two-step verification
adds a code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Aegis)
after your password: scan the QR code (drawn in the page), type one code, and save the 10 recovery codes. Lost your
phone and the codes? `claritynet --set-password --reset-two-step` on the server turns it off. A new access token, a
family password and turning two-step on ask for your password again. Every answer carries strict browser security headers, so other websites can't read or change your data
and a device that names itself with code shows as plain text.

**HTTPS, activity and apps.** `--tls-cert FILE --tls-key FILE` turns on HTTPS with your own certificate (TLS 1.2 or
newer; a renewed certificate loads by itself). Behind Caddy, Nginx or `tailscale serve`, use `--listen 127.0.0.1
--trusted-proxy 127.0.0.1` ([server guide, HTTPS](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md#https)).
Settings > Security > **Activity** lists sign-ins, wrong passwords and security changes of the last 90 days; Settings >
Alerts > **Tell me when** > **Someone signs in from a new device** sends an alert when a new device signs in. **Access tokens** (Settings > Connected apps) let Home
Assistant or your scripts read devices and events without your password
([API](https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md)). Settings > Connected apps > **Home Assistant
(MQTT)** shows the devices you watch in Home Assistant as home or away (device trackers, no YAML), through your MQTT
broker ([server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md#home-assistant)).
Settings > Connected apps > **Prometheus
metrics** lets Prometheus read counts and answer times at `/metrics` with a read-only token, for Grafana graphs
([scrape job](https://github.com/lucidarasoft/clarity-net/blob/main/docs/api.md#prometheus-metrics)). On a phone,
**Add to Home Screen** (iPhone) or **Install app** (Android over HTTPS) puts ClarityNet on the home screen; it opens
full screen with its own icon.

**Settings without editing files.** Every option can also be set with a variable, handy in Docker or a service:
`CLARITYNET_SERVER=1`, `CLARITYNET_PORT`, `CLARITYNET_EVERY`, `CLARITYNET_SUBNET`, `CLARITYNET_INTERNET`,
`CLARITYNET_DATA`, `CLARITYNET_UPDATES`, `CLARITYNET_UPDATE_CHECK=off`, `CLARITYNET_INSTALL` (set by the Docker image, the
Home Assistant add-on and `--service on`), `CLARITYNET_QUIET=1`, `CLARITYNET_PASSWORD_FILE`,
`CLARITYNET_LISTEN`, `CLARITYNET_ALLOW_FROM`, `CLARITYNET_HOST_NAME`, `CLARITYNET_TLS_CERT`, `CLARITYNET_TLS_KEY` and
`CLARITYNET_TRUSTED_PROXY`
(`claritynet --help` names the variable next to each option). An option on the command line wins over its
variable, and a wrong value stops ClarityNet at once with the reason. Settings > Data and backup shows the data folder and which
settings came from variables (names only, never values). `--data DIR` (or `CLARITYNET_DATA`) keeps every
ClarityNet file in that folder; two copies with their own folders and ports can run side by side.

**Health check and logs.** `http://<server>:8765/healthz` answers `{"ok": true}` while scans work, and 503 with a
short reason when the last scan failed or no scan finished for 3 scan intervals (at least 15 minutes). When a new
version is out it adds `"update": "1.2.0"` (and `"update_level": "critical"` for a security fix). It shares no
device data and needs no sign-in, so a monitor like Uptime Kuma or Docker's health check can use it. Log lines
(`date time  LEVEL  message`, levels INFO, WARN and ERROR) go to standard output, where Docker and systemd keep them:
start, each scan, settings changed (names only), alert places added or failing (kind and host only), updates and stop. `--quiet` keeps only warnings and errors.

## Phone alerts

Settings > Alerts > **Send alerts to** lists where alerts go: **This computer** (desktop notices, desktop version
only) and the places you add. **Tell me when** chooses the events, each with a switch:

| Event | Starts |
|---|---|
| A new device joins | On |
| A watched device comes or goes | On |
| An important device is offline longer than its time, and when it is back | On |
| The internet stops answering (2 checks in a row; needs the internet check), and when it is back | On |
| Scans keep failing (3 in a row), and when they work again | On for a server |
| A known device gets a new address | Off |
| Someone signs in from a new device (server) | Off |
| A new ClarityNet version is out (a security fix always alerts) | Off |

**Important** devices are the ones that should always be on, like a NAS, camera or printer: open the device, turn on
**Important** and pick 5, 15 or 60 minutes. You get "NAS is offline" once it has been gone that long ("Not seen since
02:10"), and "NAS is back online" with how long it was gone. Each important device also shows its **Uptime**: how
much of the last 24 hours and 7 days it was online while ClarityNet was watching, and its last outages; Insights
shows them all in one card. A network whose bell is off sends no device alerts.
Each place can take **All alerts** or **Only important** (important devices, the internet and scan problems).

Places, each with **Send a test** and a "How to get this" tip in its form:

- **ntfy** (a free phone app): Add > ntfy. The topic is filled in with a long random name; keep it, because anyone
  who knows a topic on ntfy.sh can read it. Scan the QR code with your phone (or open the link) to subscribe, then
  press **Send a test**. Your own ntfy server works too: change the server address. A server with a self-signed
  certificate is refused; use `http://` on your home network, or a real certificate.
- **Pushover** (user key and app token), **Gotify** (your server and an app token), **Telegram** (a bot token from
  @BotFather and the chat ID): plain text, a tap opens the device.
- **Discord**, **Slack** and **Microsoft Teams** (a channel's webhook or workflow address). Names show as typed: a device
  called `@everyone` pings nobody, and Markdown or HTML in a name stays plain text.
- **Email**: your mail server with STARTTLS (port 587) or SSL (465); the server's certificate is checked. Gmail and
  Outlook need an app password. Plain text plus a simple HTML part, subject like "ClarityNet: new device Galaxy-Tab".
- **Webhook** (for Home Assistant, n8n and others): Add > Webhook, paste the address. ClarityNet sends JSON:
  `{"event", "time": "2026-12-11T14:05:00Z", "level": "normal" | "important", "device": {"key", "name", "ip", "mac",
  "maker", "kind"}, "link"}`. Events: `joined`, `back`, `left`, `offline` and `online` (with `"since"`, and `"gone"` in
  seconds), `address` (with `"was"`), `internet_down` and `internet_back`, `scans_failing` (with `"text"`) and
  `scans_ok`, `update` (with `"version"`), `signin` (with `"signin": {"device", "address"}`) and `test`; the last ones
  have `"device": null`. Several new devices at once add `"devices"` and `"count"`; several alerts of one scan come as
  `group`, each one in `"alerts"`; `held_back` says the hourly limit was reached; `summary` (with `"title"`, `"text"`,
  and `"alerts"`, `"more"` or `"day"`) ends quiet hours or is the daily summary. With a secret, the header
  `X-ClarityNet-Signature: sha256=<hex>` holds an HMAC-SHA256 of the body made with it.

Tapping an alert opens that device in the dashboard (after sign-in). **Dashboard address for links** sets the address
links use; it starts with the first one ClarityNet shows. Use an address your phone can open (at home, or over a
VPN). Sending never holds up a scan: each alert is tried 3 times, and the place shows the last problem ("Last send
failed at 14:05: Can't reach ntfy.example.com"). Tokens, passwords, secrets and webhook addresses stay in `secrets.json` in the
data folder (only you can read it); the page shows only their last 4 characters, and saved reports and logs never
hold them.

Alerts stay calm, for every place and this computer's desktop notices alike:

- Everything one scan finds comes as one message ("3 new devices: Galaxy-Tab, iPhone, Unknown (Espressif)"), kept
  under 4 KB ("... and 47 more"). A place set to **Only important** gets only the important part.
- At most 10 messages an hour per place (the clock hour). Then one "More alerts held back" and nothing until the hour
  ends; the rest stay in Activity and in the daily summary.
- **Quiet hours** (for example 23:00 to 07:00): nothing is pushed. When they end, each place gets one message with what
  happened, even if ClarityNet restarted in the night. **New devices still alert** lets strangers through at once.
- **Daily summary** at a time you pick: devices seen, new devices, outages of important devices and internet downtime
  ("A quiet day: no new devices, no outages."). Missed while ClarityNet was off, it comes up to 3 hours late; a time
  inside quiet hours comes with their end, in the same message.

Times follow this computer's clock (Docker: set `TZ`). Held alerts and the hourly counts live in `alerts.json` in the
data folder. The important devices' outages, the internet and the scans also show in Activity.

## Updates

ClarityNet asks GitHub, where its releases live, once a day whether there is a new version. It sends no device
names and no ID. With **Automatic updates** on (Settings > About and updates, the default), it installs a new version
while the page is closed, starts again in a few seconds, and says "ClarityNet updated". Off: it tells you, and you
choose **Update** or **Later** (in an hour, tomorrow, or skip that version). Every update is signed by
LucidaraSoft; ClarityNet checks the signature, size and checksum before it installs anything, and keeps a copy of
your data from before. A new version reaches copies over one to two days after its release, so a rare bad one
can be stopped first; fixes for something important arrive at once.

| Installed with | How it updates |
|---|---|
| The Windows installer | By itself. An install for everyone on the computer asks Windows for administrator approval |
| The one file (`.pyz`) | By itself, in the same place |
| `pip` in your own environment | By itself |
| `pipx`, `uv tool`, or your system's Python | Settings shows the command to run (`pipx upgrade claritynet`, ...) |
| The Linux service (`--service on`) | By itself at night: a small helper run by the system installs it and starts the service again |
| Docker | Settings shows the command: `docker compose pull && docker compose up -d` (your data stays) |
| The Home Assistant add-on | Home Assistant updates it |
| A source checkout | `git pull` |

In server mode (`--server`) a new version installs at night, from 2 to 5 am server time, when no page is open; a
security fix doesn't wait for the night. Only the owner can start or postpone an update; access tokens can't.

On mobile data or a phone hotspot (your system says the connection is limited, or you turned on **Limited data**
for that network in Settings > Networks), updates wait until you choose **Download anyway**. To send nothing at
all, start ClarityNet with `--no-update-check`.

## Good to know

- **Allow it through the firewall.** If Windows or macOS asks whether Python may use the network, click
  **Allow**. That lets ClarityNet hear the names devices give when they join.
- **Linux:** hearing those names needs administrator rights. Everything else works without them.
- **Port checks.** To show what a device offers, ClarityNet knocks on a few well-known ports, one at a time.
  Security software on other devices may still see this as a scan and warn its owner, so port checks are off on
  new networks (your first network is usually home, so it starts on). Choose per network in Settings > Networks.
  **Check more ports** (in a device's Services) looks at about 100 ports, only when you press it, in about 2
  minutes. Only check devices you own.
- **Windows SmartScreen** may say it doesn't know the installer yet. Choose **More info**, then **Run anyway**.
  This goes away once the installer is signed.
- **Your data** stays in `%LOCALAPPDATA%\claritynet` (Windows), `~/Library/Caches/claritynet` (macOS)
  or `~/.cache/claritynet` (Linux), or the folder you chose with `--data`. Settings shows the exact place.

## Downloads

Every release is on the [Releases page](https://github.com/lucidarasoft/clarity-net/releases/latest), named with its version:

| File | For |
|---|---|
| `ClarityNet-Setup-<version>.exe` | Windows: the app with its own Python, Start menu entry and uninstaller |
| `claritynet-<version>.pyz` | One file, no install: `python claritynet-<version>.pyz` |
| `claritynet.pyz` | The same file under a name that never changes: [always the newest](https://github.com/lucidarasoft/clarity-net/releases/latest/download/claritynet.pyz) |
| `claritynet-<version>-py3-none-any.whl` | Installing with pip, offline |
| `claritynet-<version>.tar.gz` | The source code |
| `claritynet-update.json` and `.sig` | What ClarityNet reads to update itself: the files, their checksums, and LucidaraSoft's signature |

Each release shows its build ID too. ClarityNet shows the same ID in Settings > About and updates.

The Docker image `ghcr.io/lucidarasoft/claritynet` comes with every release, tagged with its version (`1.1.3`),
`1.1`, `1` and `latest`, for `linux/amd64`, `linux/arm64` and `linux/arm/v7`. It holds the same wheel and is
signed with cosign (see the [server guide](https://github.com/lucidarasoft/clarity-net/blob/main/docs/server.md#docker-in-3-steps)).

## Security

To report a security problem privately, see [SECURITY.md](https://github.com/lucidarasoft/clarity-net/blob/main/SECURITY.md). What ClarityNet does to keep your data
safe: [docs/security.md](https://github.com/lucidarasoft/clarity-net/blob/main/docs/security.md).

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](https://github.com/lucidarasoft/clarity-net/blob/main/CONTRIBUTING.md) for building, testing and releases.

## License

Apache License 2.0. See [LICENSE](https://github.com/lucidarasoft/clarity-net/blob/main/LICENSE) and [NOTICE](https://github.com/lucidarasoft/clarity-net/blob/main/NOTICE). Copyright 2026 LucidaraSoft.
