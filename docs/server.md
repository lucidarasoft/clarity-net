<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Server guide: Server mode (24/7 monitoring)

Run ClarityNet in server mode on a computer that stays on. Then open the dashboard from any device at home (phone,
tablet or computer), or from anywhere through a [VPN](#remote-access), with a password. Alerts reach your phone. It takes about 10 minutes.

Contents: [Quick start](#quick-start) | [First sign-in](#first-sign-in) | [Docker](#docker) |
[Linux service](#linux-service) | [Windows or Mac at boot](#windows-or-mac-at-boot) | [Home Assistant](#home-assistant) |
[NAS notes](#nas-notes) | [Sign-in, 2FA and family view](#sign-in-2fa-and-family-view) | [Who can open it](#who-can-open-it) |
[Remote access](#remote-access) | [HTTPS](#https) | [Move your data](#move-your-data) |
[Environment variables](#environment-variables) | [Health check and logs](#health-check-and-logs) |
[Troubleshooting](#troubleshooting) | [Updates](#updates) | [Security summary](#security-summary)

## Quick start

Pick the line for your computer, run it, then go on with [First sign-in](#first-sign-in).

**Raspberry Pi, NAS or Linux server with Docker** (easiest). In an empty folder, save
[compose.yaml](https://github.com/lucidarasoft/clarity-net/blob/main/compose.yaml), set `TZ` in it to your time zone
(for example `Asia/Colombo`), then:

```
docker compose up -d
docker logs claritynet
```

**Linux without Docker** (Raspberry Pi OS, Debian, Ubuntu and others with systemd):

```
sudo pipx install --global claritynet
sudo claritynet --service on
journalctl -u claritynet
```

**A Windows PC or Mac that stays on.** Windows: in ClarityNet, Settings > General > **Server mode** > **Turn on**
(or tick **Server mode** in the installer). Windows asks for approval. Mac: install with `pipx install claritynet`,
then `sudo claritynet --service on`. Then open `http://127.0.0.1:8765` on that computer.

**Home Assistant OS.** Settings > Add-ons > Add-on store > menu (three dots) > **Repositories**, add
`https://github.com/lucidarasoft/clarity-net#home-assistant`, install **ClarityNet**, choose **Start** and turn on
**Show in sidebar**.

Docker works on **Linux hosts only**: Docker Desktop on Windows and macOS runs containers in a small virtual machine,
where ClarityNet can't see your devices. Use the normal install there.

## First sign-in

At the first start, ClarityNet makes a one-time **setup code** (8 letters and numbers). It shows that you can reach
the server, so nobody else on your network can set the password first. ClarityNet writes it in its log:

| Running with | Where to see the log |
|---|---|
| A terminal (`claritynet --server`) | In that terminal |
| Docker | `docker logs claritynet` |
| The Linux service | `journalctl -u claritynet` |
| Home Assistant | The add-on's **Log** tab |
| Windows or Mac at boot | No log window: open `http://127.0.0.1:8765` on that computer, with no code |

The log shows lines like these (your address and code differ):

```
2026-12-11 14:05:11  INFO  Dashboard: http://192.168.1.20:8765
2026-12-11 14:05:11  WARN  First start: open http://192.168.1.20:8765 and enter the setup code K7QD-3MZP
2026-12-11 14:05:11  WARN  On this computer, open http://127.0.0.1:8765 instead: no setup code needed there.
```

![Setting up the owner password](server-setup.png)

1. On your phone or laptop, open the address. `http://<computer name>.local:8765` often works too.
2. Type the setup code. It works for 60 minutes; restart ClarityNet for a new one. A browser on the server itself
   needs no code if it opens `http://127.0.0.1:8765` (the server's network address asks for the code there too).
3. Choose a password of at least 15 characters. **Suggest a passphrase** makes a password of four random words. Save it in your
   password manager, then choose **Save and open**.
4. Other devices sign in with that password. **Keep me signed in** keeps a device signed in for 30 days from its
   last visit.

<img src="server-sign-in.png" alt="Signing in on a phone" width="300">

**On the phone's home screen:** iPhone: Share > **Add to Home Screen**. Android: menu (three dots) > **Add to Home
screen** (over HTTPS: **Install app**). ClarityNet then opens full screen with its own icon.

Next: [phone alerts](alerts.md#phone-alerts-in-2-minutes), and for each phone you care about, turn on **Alert when
it joins or leaves** in its details.

In server mode ClarityNet scans every 5 minutes (1, 5 or 15), writes one log line per scan, and has no browser window
or desktop notifications. Settings > General lists the addresses to open it, each with Copy, and says how to stop it
for the way it was started. Started in a terminal: press Ctrl+C in that terminal window, or run `claritynet --quit`
in another terminal on the server computer. ClarityNet saves your data before it stops. Try a demo with sample devices:
`claritynet --server --demo` (it keeps everything in memory: nothing is saved, and your real data is not touched).

## Docker

The [compose.yaml](https://github.com/lucidarasoft/clarity-net/blob/main/compose.yaml) in the repository:

```yaml
services:
  claritynet:
    image: ghcr.io/lucidarasoft/claritynet:1
    container_name: claritynet
    network_mode: host               # to see the devices on your network (Linux only)
    restart: unless-stopped
    environment:
      TZ: Etc/UTC                    # your time zone, for log and alert times, e.g. Asia/Colombo
    volumes:
      - ./claritynet:/data           # your devices, names and settings
    cap_drop: [ALL]
    cap_add: [NET_RAW, NET_BIND_SERVICE]   # ping, and hearing the names phones give when they join
    security_opt: [no-new-privileges:true]
    read_only: true
    tmpfs: [/tmp]
```

Without compose, one command does the same:

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
```

- Your data is in the `claritynet` folder next to `compose.yaml`. Your data is kept after restarts and image updates.
- The image has only two rights: `NET_RAW` (ping) and `NET_BIND_SERVICE` (hearing the names phones give when they
  join, on port 67). Its files can't change while it runs.
- Another port: add `CLARITYNET_PORT: "9000"` under `environment` (not `--port`, so the health check follows).
- Other options: see [Environment variables](#environment-variables).
- `docker ps` shows `healthy` once ClarityNet works.
- Check that the image is ours (optional, needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

  ```
  cosign verify ghcr.io/lucidarasoft/claritynet:1 \
    --certificate-identity https://github.com/lucidarasoft/clarity-net/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## Linux service

`--service on` adds a systemd service. It starts at every boot and after a crash, and runs as a user of its own
with only two rights: ping, and hearing the names phones give when they join. Install with `sudo pipx install
--global claritynet` (pipx 1.5 or newer), so the service's user can read the program. Or put `claritynet.pyz` from
the [releases](https://github.com/lucidarasoft/clarity-net/releases/latest) in `/opt/claritynet/` and use
`sudo python3 /opt/claritynet/claritynet.pyz` in place of `sudo claritynet`.

| Command | What it does |
|---|---|
| `claritynet --service status` | Is it running, on which port, where its data is |
| `sudo claritynet --service on --port 9000` | Another port (run it again to change the port; it updates the service) |
| `sudo claritynet --service off` | Remove the service. Your data is kept in `/var/lib/claritynet` |
| `sudo systemctl restart claritynet` | Start it again |
| `sudo claritynet --set-password` | A new owner password (every device is signed out) |
| `sudo claritynet --update` | Install a new version now |
| `journalctl -u claritynet -f` | Follow its log |

- More options: `sudo systemctl edit claritynet`, add for example `[Service]` and
  `Environment=CLARITYNET_HOST_NAME=nas.home` on the next line, then `sudo systemctl restart claritynet`.
- To delete the data after `--service off`:
  `sudo rm -r /var/lib/claritynet /var/lib/private/claritynet /var/cache/claritynet-update`.
- A copy you started yourself keeps its own data in your home folder. To take its names to the service, see
  [Move your data](#move-your-data).
- **"The service can't read ClarityNet's program files"**: it is installed in your home folder. Use
  `sudo pipx install --global claritynet`, or the `.pyz` in `/opt/claritynet/`.
- **"This system doesn't use systemd"**: use [Docker](#docker), or start `claritynet --server` with your system's
  own start-up tool.

## Windows or Mac at boot

ClarityNet starts each time the computer starts, even before anyone signs in. It runs as your user and uses your
normal data folder. Open it in a browser.

- **Windows:** a scheduled task that starts a minute after Windows starts. Windows keeps no password for it, so
  changing your Windows password changes nothing. The easy way: Settings > General > **Server mode** > **Turn on**.
  Windows asks for approval (an administrator's password, if your account is not one). Then the desktop app closes,
  ClarityNet starts again in server mode, and the page opens it.
- **Windows icon:** while you are signed in, a ClarityNet icon in the notification area (next to the clock) opens
  the dashboard. Its menu: **Open ClarityNet**, **Scan now**, **Hide this icon** (only the icon goes; ClarityNet keeps
  running) and **Stop ClarityNet** (after you confirm, it stops until Windows restarts). To show a hidden icon again:
  Settings > General > **Show the ClarityNet icon in the notification area**.
- **Windows, stop or turn off from any device:** Settings > General > **Stop ClarityNet** stops it until Windows
  restarts. **Server mode** > **Turn off** stops it and it no longer starts with Windows (no approval needed); to use
  ClarityNet again, open it from the Start menu.
- **Mac:** a LaunchDaemon that starts ClarityNet at every boot, as you (never as root).

The command, for each way you installed it (Windows: a normal terminal; Windows asks for approval):

| Installed with | Turn it on |
|---|---|
| The Windows installer | `claritynet --service on` (open a new terminal after you install) |
| `pip` or `pipx` on Windows | `claritynet --service on`, or always: `py -m claritynet --service on` |
| The `.pyz` file | `py claritynet.pyz --service on` (in its folder; Mac: `sudo python3 claritynet.pyz --service on`) |
| From source | `py run.py --service on` |
| `pipx` on a Mac | `sudo claritynet --service on` |

| Command | What it does |
|---|---|
| `claritynet --service status` | Is it running, on which port |
| `claritynet --service on --port 9000` | Another port (run it again to change the port) |
| `claritynet --service off` | Remove it (Mac: with `sudo`). Your data is kept |

- `--service on` turns off **Start at sign-in**, and turning on **Start at sign-in** removes the server at boot.
- The computer must not sleep: Windows Settings > System > Power > **Never** (when plugged in); Mac: System
  Settings > Energy > **Prevent automatic sleeping**.
- Windows Firewall: the installer's rule lets phones in; turning server mode on adds it when it is missing. Running
  from Python (`pip`, `.pyz`) instead? Allow that `python.exe` on private networks.
- Updates: the Windows app installed **for me only** updates automatically at night. An install **for everyone** needs an
  administrator for each update, so Settings shows a download link instead. On a Mac, the `.pyz` or `pip` copy
  updates automatically at night.

## Home Assistant

**The add-on** (Home Assistant OS on amd64, arm64 and 32-bit ARM): see [Quick start](#quick-start). The sidebar
panel needs no extra password: Home Assistant has signed you in. ClarityNet's own address (port 8765, for phones
and other computers) still asks for one: set it in Settings > Security > **Password**, or with the setup code from
the add-on's **Log** tab. The add-on's **Configuration** tab sets the scan interval, the network range and the
internet check.

**Home or away in Home Assistant** (MQTT; works with the add-on or any other way of running ClarityNet):

1. Install an MQTT broker (the **Mosquitto broker** add-on) and add the **MQTT** integration.
2. In ClarityNet: Settings > Integrations > **Home Assistant (MQTT)**. Type the broker's address (in the add-on:
   `localhost`), a Home Assistant user and its password, then **Test connection** and **Save and turn on**.
3. Turn on **Alert when it joins or leaves** for the phones you care about.

Each watched device appears as a device tracker (`home` or `not_home`), with sensors for devices online, new devices
and (with the internet check on) the internet. A phone shows as away after it is missing for the **Gone after** time. No YAML is needed. TLS (port 8883)
checks the broker's certificate. For your own sensors, see the [API](api.md#home-assistant-example).

## NAS notes

ClarityNet needs the **host network** on every NAS. Without it, it sees only Docker's own network.

- **Synology (Container Manager):** Project > Create, choose a folder, paste the `compose.yaml` above.
- **Unraid:** Docker > Add Container. Repository `ghcr.io/lucidarasoft/claritynet:1`, Network Type **Host**, a path
  `/data` to a share folder, and in **Extra Parameters** (Advanced View):
  `--cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true --read-only --tmpfs /tmp`
- **TrueNAS SCALE:** Apps > Discover Apps > Install via YAML, paste the `compose.yaml` with `/data` on a dataset.

## Sign-in, 2FA and family view

- **Password.** Only the owner can open the dashboard. Settings > Security > **Password** changes it; every other
  device is then signed out. Settings > Security > **Signed in** lists every signed-in device with its address and
  last use: sign out any you don't know. **Activity** lists sign-ins and security changes of the last 90 days.
- **Wrong passwords.** After 5 in 15 minutes, a device waits 30 seconds, then longer each time (up to 15 minutes).
- **Two-step verification (2FA).** Settings > Security > **Two-step verification (2FA)** adds a code from an
  authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Aegis) after your
  password. Scan the QR code, type one code, and save the 10 recovery codes.
- **Family view.** Settings > Family view gives your family a password of their own. They see every device, its
  history and Insights, and can use **Ping now**, but can't rename, scan or change settings.
- **Password asked again.** A new access token, a family password and turning two-step on ask for your password again.
- **Forgot the password?** On the server: `claritynet --set-password` (Docker: `docker exec -it claritynet
  claritynet --set-password`). Every device is then signed out and every wait ends.
- **Docker secrets.** `--password-file FILE` (or `CLARITYNET_PASSWORD_FILE`) sets the password when none is set yet.

The command line on the server (`--quit`, a second start) works without a password. The desktop version never asks
for one.

## Who can open it

- Only devices on your home network get an answer: private ranges, link-local and the 100.64.0.0/10 range of VPNs
  like Tailscale. Others get "Not allowed". `--allow-from 192.168.1.0/24` answers only that range (a comma between
  several; the server itself always works).
- The page opens only by a name ClarityNet knows (this blocks a web attack called DNS rebinding). Add your own:
  `--host-name nas.home`.
- `--listen 127.0.0.1` keeps it on the server only (behind a reverse proxy); `--listen ::` adds IPv6.
- If the port is busy, ClarityNet does not start and says so (pick another with `--port`), so bookmarks keep working.

## Remote access

Use a VPN: [Tailscale](https://tailscale.com) (easiest, free for home use) or WireGuard. Install it on the server
and on each phone or computer you use, then open the server's VPN address, for example `http://100.101.102.103:8765`.

**Never forward the port on your router.** That puts the dashboard on the open internet, where attackers try passwords
all the time. A VPN lets only your own devices in.

## HTTPS

At home and over a VPN, traffic is already private. HTTPS adds safety on a shared network, and the browser shows a
lock. Over plain HTTP from another device, the sign-in page says **Not encrypted**. Pick one way:

### Your own certificate

Give ClarityNet a certificate and its key (PEM files, the key without a password), for example from Tailscale
(`tailscale cert pi.tail1234.ts.net` writes both) or Let's Encrypt:

```
claritynet --server --tls-cert /etc/ssl/pi.crt --tls-key /etc/ssl/pi.key --host-name pi.tail1234.ts.net
```

In Docker, put the files in a `certs` folder next to `compose.yaml` and add:

```yaml
    environment:
      CLARITYNET_TLS_CERT: /certs/pi.crt
      CLARITYNET_TLS_KEY: /certs/pi.key
      CLARITYNET_HOST_NAME: "pi.tail1234.ts.net"
    volumes:
      - ./certs:/certs:ro
```

Then open `https://pi.tail1234.ts.net:8765`. That port then uses only HTTPS (TLS 1.2 or newer). A renewed
certificate loads automatically within 5 minutes, or at once with `docker kill -s HUP claritynet` (without Docker:
`kill -HUP <process id>`). A self-signed certificate works, but browsers warn about it.

### Behind a reverse proxy (Caddy, Nginx, tailscale serve)

Start ClarityNet so it listens on that computer only and trusts the proxy to give the visitor's real address:

```
claritynet --server --listen 127.0.0.1 --trusted-proxy 127.0.0.1 --host-name nas.home
```

Docker: `CLARITYNET_LISTEN: "127.0.0.1"`, `CLARITYNET_TRUSTED_PROXY: "127.0.0.1"` and
`CLARITYNET_HOST_NAME: "nas.home"` under `environment`. Behind a proxy every device needs the setup code at the
first start, the server itself too.

**Caddy** (`Caddyfile`):

```
nas.home {
    tls internal
    reverse_proxy 127.0.0.1:8765
}
```

`tls internal` makes a certificate with Caddy's own authority: install its root on your devices (`caddy trust`), or
use a real domain name.

**Nginx:**

```
server {
    listen 443 ssl;
    server_name nas.home;
    ssl_certificate     /etc/ssl/nas.home.crt;
    ssl_certificate_key /etc/ssl/nas.home.key;

    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $http_host;
    }
}
```

Keep all four `proxy_set_header` lines: without them ClarityNet sees every visit as the proxy.

**tailscale serve:** run `tailscale serve --bg 8765` on the server. It shows an address like
`https://pi.tail1234.ts.net`; allow that name with `--host-name pi.tail1234.ts.net`.

Forgot `--trusted-proxy`? The log says so once. ClarityNet never sends HSTS, so the dashboard still opens over HTTP
if you stop using HTTPS later.

## Move your data

Started on a laptop? Take your device names, groups, notes and history to the server:

1. On the old copy: Settings > Data and backup > **Download backup**.
2. On the server: Settings > Data and backup > **Restore from backup** > **Choose file**.
3. Pick **Add to what's here** (names fill only empty ones; history is joined) or **Replace everything**. Tick
   **Also restore settings** to take the scan times, alert rules and quiet hours too.

Passwords, sign-ins, access tokens and alert channels are never in a backup: set them again on the server.

From the command line, with ClarityNet stopped: `claritynet --restore claritynet-backup-2026-12-02.json` (add
`--replace` to replace). Docker: copy the file into the `claritynet` folder, then `docker compose stop`,
`docker compose run --rm claritynet --restore /data/claritynet-backup-2026-12-02.json`, `docker compose up -d`.

## Environment variables

Every option can also be set with an environment variable, useful in Docker or a service. An option on the command line takes priority, and a
wrong value stops ClarityNet at once with the reason. `claritynet --help` names the variable next to each option.

| Variable | Option |
|---|---|
| `CLARITYNET_SERVER=1` | `--server` |
| `CLARITYNET_PORT` | `--port` |
| `CLARITYNET_EVERY` | `--every` (1, 5 or 15) |
| `CLARITYNET_SUBNET` | `--subnet` |
| `CLARITYNET_INTERNET` | `--internet` |
| `CLARITYNET_DATA` | `--data` |
| `CLARITYNET_LISTEN`, `CLARITYNET_ALLOW_FROM`, `CLARITYNET_HOST_NAME` | `--listen`, `--allow-from`, `--host-name` |
| `CLARITYNET_TLS_CERT`, `CLARITYNET_TLS_KEY`, `CLARITYNET_TRUSTED_PROXY` | `--tls-cert`, `--tls-key`, `--trusted-proxy` |
| `CLARITYNET_PASSWORD_FILE` | `--password-file` |
| `CLARITYNET_UPDATES` | `--updates` (`on` or `off`) |
| `CLARITYNET_UPDATE_CHECK=off` | `--no-update-check` |
| `CLARITYNET_QUIET=1` | `--quiet` (only warnings and errors in the log) |

`CLARITYNET_INSTALL` is set by the Docker image, the Home Assistant add-on and `--service on`, so updates work the
right way. Settings > Data and backup shows which settings came from variables (names only, never values).

## Health check and logs

`http://<server>:8765/healthz` answers `{"ok": true}` while scans work, and 503 with a short reason when the last scan
failed or no scan finished for 3 scan intervals (at least 15 minutes). When a new version is out it adds
`"update": "1.2.0"` (and `"update_level": "critical"` for a security fix). It shares no device data and needs no
sign-in, so Uptime Kuma or Docker's health check can use it.

Log lines (`date time  LEVEL  message`; INFO, WARN, ERROR) go to standard output, where Docker and systemd keep
them: start, each scan, settings changed (names only), alert channels added or failing, updates and stop.

## Troubleshooting

**No devices, and "Scan failed: ClarityNet runs inside Docker's own network".** Add `network_mode: host` (or
`--network host`), then `docker compose up -d`. Docker Desktop (Windows, macOS) can't do this: install ClarityNet
normally.

**Phones show no names.** In Find it, the status says "Watching" instead of "Listening and watching". In Docker, keep
`cap_add: [NET_RAW, NET_BIND_SERVICE]`. Without Docker on Linux, this needs administrator rights. A firewall on the
server must let in UDP port 67.

**"That password is not right."** Set a new one on the server: `docker exec -it claritynet claritynet
--set-password` (without Docker: `claritynet --set-password`; a Linux service: `sudo claritynet --set-password`).

**Lost the phone with the authenticator app.** Sign in with a recovery code (**Use a recovery code**), then turn
two-step verification (2FA) off and on again with the new phone. No recovery codes either? On the server:
`claritynet --set-password --reset-two-step` (Docker: `docker exec -it claritynet claritynet --set-password
--reset-two-step`).

**The two-step code is always wrong.** The server and the phone must agree on the time (within a minute). Check the
server's clock (`timedatectl` on Linux) and the phone's automatic time.

**"Too many tries. Try again in 0:30."** Wait, or run `--set-password` on the server: it ends every wait.

**Wrong times in the log or in alerts.** Set `TZ` to your time zone (for example `TZ: Asia/Colombo`), then
`docker compose up -d`. Without `TZ`, times are UTC.

**"Port 8765 is in use by another program."** Docker: `CLARITYNET_PORT: "9000"` under `environment`. Without
Docker: `--port 9000`.

**"Unknown address. Start ClarityNet with --host-name <name> to allow it."** Add that name:
`CLARITYNET_HOST_NAME: "nas.home"` (or `--host-name nas.home`).

**"Not allowed. ClarityNet answers only devices on your home network."** Use the VPN, or name the range:
`CLARITYNET_ALLOW_FROM: "192.168.1.0/24"` (or `--allow-from`).

**"Connection was reset" after HTTPS was turned on.** That port uses only HTTPS now: open `https://`.

**"HTTPS can't start: ..."** ClarityNet can't read the certificate or the key, or they don't belong together. Check
both paths (in Docker, the paths inside the container) and that the key has no password.

**Windows: "Windows did not accept the task that starts the server."** On a work computer, a policy may block tasks
that run while nobody is signed in. If an administrator approved it for your standard account, Windows may also refuse
a task for another account. Then ask your administrator, or run `claritynet --server` while you are signed in.

**Windows: "Not turned on. Windows approval was not given."** Try again and choose **Yes** in the Windows prompt. The
prompt may wait in the taskbar: look for a flashing shield icon.

**Windows: `claritynet` is not found.** Open a new terminal after you install (the installer adds `claritynet` to
the PATH). Installed with `pip`: use `py -m claritynet`.

**Windows or Mac: `--service status` says "not running".** Restart the computer, or run `claritynet --service on`
again. Mac: `sudo launchctl kickstart system/com.lucidarasoft.claritynet.server`.

**Other problems.** The log (`docker logs claritynet`, `journalctl -u claritynet`) says what happened. Open an
[issue](https://github.com/lucidarasoft/clarity-net/issues) with the step and the message.

## Updates

Settings > About and updates shows a new version. Every update is signed by LucidaraSoft and checked before it
installs, and your data is kept. With **Automatic updates** on, a server installs a new version at night (2 to 5 am,
server time) when no page has been open for 10 minutes; a security fix doesn't wait. Only the owner can start or
postpone an update.

| Running with | How it updates |
|---|---|
| Docker | `docker compose pull && docker compose up -d` in the folder of `compose.yaml` (with `docker run`: pull the image, remove the container, run the same command again). Set `TZ` so "night" is your night |
| The Linux service | Automatically. A small helper run by the system downloads, checks, tests and installs it, then starts the service again. Now: `sudo claritynet --update`. What it did: `journalctl -u claritynet-update` |
| The single file (`.pyz`) or `pip` in your own environment | Automatically, at night |
| Windows or Mac at boot | See [Windows or Mac at boot](#windows-or-mac-at-boot) |
| `pipx` in your home folder | Settings shows the command: `pipx upgrade claritynet` |
| The Home Assistant add-on | Home Assistant offers each new version |

`CLARITYNET_UPDATE_CHECK=off` stops the daily check. `CLARITYNET_UPDATES=off` keeps the check but never installs
automatically. An alert can notify you when a new version is out (Settings > Alerts > **Notify me when**).

## Security summary

- Only the owner can open the dashboard: a password of at least 15 characters, set with a one-time code from the
  log, kept only as a hash (scrypt). Two-step verification (2FA) if you want it.
- Wrong passwords make a device wait, longer each time.
- ClarityNet answers only devices on your home network (and VPN ranges), and only by names it knows.
- Strict browser security headers: other websites can't read or change your data.
- Apps read the [API](api.md) with tokens you can remove at any time, never with your password.
- No account, no cloud. Alerts go only to the channels you add.
- Docker: two rights only, files that can't change, and an image signed by our release job.

The full list, and the check against OWASP ASVS: [security.md](security.md). To report a problem privately:
[SECURITY.md](../SECURITY.md).
