<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Server guide: Server mode (24/7 monitoring)

Run ClarityNet in server mode on a computer that stays on. Then open the dashboard from any device at home (phone,
tablet or computer), or from anywhere through a [VPN](#remote-access), with a password. Alerts reach your phone. Setting it up takes about 10 minutes.

Contents: [Quick start](#quick-start) | [First sign-in](#first-sign-in) | [Docker](#docker) |
[Linux service](#linux-service) | [Windows or Mac at boot](#windows-or-mac-at-boot) | [Home Assistant](#home-assistant) |
[NAS notes](#nas-notes) | [Sign-in, 2FA and family view](#sign-in-2fa-and-family-view) | [Who can open it](#who-can-open-it) |
[Remote access](#remote-access) | [HTTPS](#https) | [Move your data](#move-your-data) |
[Environment variables](#environment-variables) | [Health check and logs](#health-check-and-logs) |
[Troubleshooting](#troubleshooting) | [Updates](#updates) | [Security summary](#security-summary)

## Quick start

Find the steps for your computer, follow them, then go on to [First sign-in](#first-sign-in).

**Raspberry Pi, NAS or Linux server with Docker** (the easiest way). In an empty folder, save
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

**A Windows PC or Mac that stays on.** On Windows, open Settings > General > **Server mode** in ClarityNet and choose
**Turn on** (or tick **Server mode** in the installer). Windows may ask for approval. On a Mac, install with
`pipx install claritynet`, then run `sudo claritynet --service on`. Then open `http://127.0.0.1:8765` on that computer.

**Home Assistant OS.** Open Settings > Add-ons > Add-on store > menu (three dots) > **Repositories**, and add
`https://github.com/lucidarasoft/clarity-net#home-assistant`. Then install **ClarityNet**, choose **Start** and turn on
**Show in sidebar**.

Docker works on **Linux hosts only**. Docker Desktop on Windows and macOS runs containers in a small virtual machine,
where ClarityNet cannot see your devices. On Windows and macOS, use the normal install.

## First sign-in

At the first start, ClarityNet makes a one-time **setup code** (8 letters and numbers). Only someone who can see the
server's log has this code, so nobody else on your network can set the password first. ClarityNet writes it in its log:

| Running with | Where to see the log |
|---|---|
| A terminal (`claritynet --server`) | In that terminal |
| Docker | `docker logs claritynet` |
| The Linux service | `journalctl -u claritynet` |
| Home Assistant | The add-on's **Log** tab |
| Windows or Mac at boot | There is no log window. Open `http://127.0.0.1:8765` on that computer, and no code is needed |

The log shows lines like these (your address and code differ):

```
2026-12-11 14:05:11  INFO  Dashboard: http://192.168.1.20:8765
2026-12-11 14:05:11  WARN  First start: open http://192.168.1.20:8765 and enter the setup code K7QD-3MZP
2026-12-11 14:05:11  WARN  On this computer, open http://127.0.0.1:8765 instead. No setup code is needed there.
```

![Setting up the owner password](server-setup.png)

1. On your phone or laptop, open the address. `http://<computer name>.local:8765` often works too.
2. Type the setup code. It works for 60 minutes. To get a new one, restart ClarityNet. A browser on the server itself
   needs no code if it opens `http://127.0.0.1:8765`. If it opens the server's network address, it also needs the code.
3. Choose a password of at least 15 characters. **Suggest a passphrase** makes a password of four random words. Save it in your
   password manager, then choose **Save and open**.
4. Other devices sign in with that password. **Keep me signed in on this device** keeps a device signed in for 30 days
   from its last visit.

<img src="server-sign-in.png" alt="Signing in on a phone" width="300">

**Add it to your phone's home screen.** On an iPhone, choose Share > **Add to Home Screen**. On Android, choose menu
(three dots) > **Add to Home screen** (over HTTPS, **Install app**). ClarityNet then opens full screen with its own icon.

Next, set up [phone alerts](alerts.md#phone-alerts-in-2-minutes). For each phone you want to follow, turn on **Alert
when it joins or leaves** in its details.

In server mode, ClarityNet scans every 5 minutes (you can choose 1, 5 or 15) and writes one log line for each scan. It
does not open a browser window or show desktop notifications. Settings > General lists the addresses where you can open
it, each with a Copy button. It also says how to stop ClarityNet, based on how it was started. If you started it in a
terminal, press Ctrl+C in that terminal, or run `claritynet --quit` in another terminal on the server. ClarityNet
saves your data before it stops. To try a demo with sample devices, run `claritynet --server --demo`. The demo keeps
everything in memory, so nothing is saved and your real data is not changed.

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

Without Compose, this one command does the same:

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
```

- Your data is in the `claritynet` folder next to `compose.yaml`. It is kept after restarts and image updates.
- The image has only two rights: `NET_RAW` (ping) and `NET_BIND_SERVICE` (hearing the names phones give when they
  join, on port 67). Its files cannot change while it runs.
- To use another port, add `CLARITYNET_PORT: "9000"` under `environment`. Do not use `--port`, because the health
  check reads only the variable.
- For other options, see [Environment variables](#environment-variables).
- `docker ps` shows `healthy` once ClarityNet works.
- To check that the image comes from LucidaraSoft (optional, needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

  ```
  cosign verify ghcr.io/lucidarasoft/claritynet:1 \
    --certificate-identity https://github.com/lucidarasoft/clarity-net/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## Linux service

`--service on` adds a systemd service. It starts each time the computer starts and after a crash. It runs as its own
user with only two rights: ping, and hearing the names phones give when they join. Install with `sudo pipx install
--global claritynet` (pipx 1.5 or newer), so the service's user can read the program. You can also put `claritynet.pyz` from
the [releases](https://github.com/lucidarasoft/clarity-net/releases/latest) in `/opt/claritynet/` and use
`sudo python3 /opt/claritynet/claritynet.pyz` in place of `sudo claritynet`.

| Command | What it does |
|---|---|
| `claritynet --service status` | Show whether it is running, its port and where its data is |
| `sudo claritynet --service on --port 9000` | Use another port (run it again to change the port, and it updates the service) |
| `sudo claritynet --service off` | Remove the service. Your data is kept in `/var/lib/claritynet` |
| `sudo systemctl restart claritynet` | Restart it |
| `sudo claritynet --set-password` | Set a new owner password (every device is signed out) |
| `sudo claritynet --update` | Install a new version now |
| `journalctl -u claritynet -f` | Show its log as it is written |

- To set more options, run `sudo systemctl edit claritynet`. Add, for example, `[Service]` and
  `Environment=CLARITYNET_HOST_NAME=nas.home` on the next line. Then run `sudo systemctl restart claritynet`.
- To delete the data after `--service off`:
  `sudo rm -r /var/lib/claritynet /var/lib/private/claritynet /var/cache/claritynet-update`.
- A copy that you started yourself keeps its own data in your home folder. To move its names to the service, see
  [Move your data](#move-your-data).
- **"The service can't read ClarityNet's program files"**: ClarityNet is installed in your home folder. Use
  `sudo pipx install --global claritynet`, or the `.pyz` in `/opt/claritynet/`.
- **"This system doesn't use systemd"**: use [Docker](#docker), or start `claritynet --server` with your system's
  own tool for programs that start with the computer.

## Windows or Mac at boot

ClarityNet starts each time the computer starts, even before anyone signs in. It runs as your user and uses your
normal data folder. You open the dashboard in a browser.

- **Windows:** a scheduled task that starts a minute after Windows starts. Windows keeps no password for it, so
  changing your Windows password does not affect it. The easy way to turn it on is Settings > General > **Server mode**
  > **Turn on**. Windows may ask for approval (an administrator's password, if your account is not an administrator).
  Then the desktop app closes, ClarityNet starts again in server mode, and the page opens it. The first time, you
  create a password there.
- **Windows icon:** while you are signed in, a ClarityNet icon in the notification area (next to the clock) opens
  the dashboard. Its menu has **Open ClarityNet**, **Scan now**, **Hide this icon** and **Stop ClarityNet**. **Hide
  this icon** hides only the icon, and ClarityNet keeps running. **Stop ClarityNet** asks you to confirm, then stops it
  until Windows restarts. To show a hidden icon again, turn on Settings > General > **Show the ClarityNet icon in the
  notification area**.
- **Windows, stop or turn off from any device:** Settings > General > **Stop ClarityNet** stops it until Windows
  restarts. **Server mode** > **Turn off** stops it, and it no longer starts with Windows (no approval is needed). Each
  one asks you to confirm. The page then says that ClarityNet has stopped, and other devices cannot open it. To use
  ClarityNet again, open it from the Start menu on the server computer. **Check again** on that page opens the
  dashboard once ClarityNet runs again.
- **Mac:** a LaunchDaemon that starts ClarityNet each time the Mac starts. It runs as you, never as root.

The command to turn it on depends on how you installed ClarityNet. On Windows, use a normal terminal, and Windows may ask
for approval:

| Installed with | Turn it on |
|---|---|
| The Windows installer | `claritynet --service on` (open a new terminal after you install) |
| `pip` or `pipx` on Windows | `claritynet --service on`, or `py -m claritynet --service on` (this always works) |
| The `.pyz` file | `py claritynet.pyz --service on` in its folder (on a Mac, `sudo python3 claritynet.pyz --service on`) |
| From source | `py run.py --service on` |
| `pipx` on a Mac | `sudo claritynet --service on` |

| Command | What it does |
|---|---|
| `claritynet --service status` | Show whether it is running, and its port |
| `claritynet --service on --port 9000` | Use another port (run it again to change the port) |
| `claritynet --service off` | Turn off server mode (on a Mac, with `sudo`). Your data is kept |

- `--service on` turns off **Start at sign-in**. Turning on **Start at sign-in** turns off server mode.
- The computer must not sleep. On Windows, set Settings > System > Power to **Never** (when plugged in). On a Mac, turn on
  System Settings > Energy > **Prevent automatic sleeping**.
- Windows Firewall: the installer's rule lets phones connect. Turning on server mode adds the rule if it is missing. If
  you run ClarityNet from Python (`pip`, `.pyz`), allow that `python.exe` on private networks.
- Updates: a Windows install **for me only** updates automatically at night. An install **for all users** needs an
  administrator for each update, so Settings shows a download link instead. On a Mac, the `.pyz` or `pip` copy
  updates automatically at night.

## Home Assistant

**The add-on** (Home Assistant OS on amd64, arm64 and 32-bit ARM): see [Quick start](#quick-start). The sidebar
panel needs no extra password, because Home Assistant has already signed you in. ClarityNet's own address (port 8765,
for phones and other computers) still asks for a password. Set it in Settings > Security > **Password**, or with the
setup code from the add-on's **Log** tab. The add-on's **Configuration** tab sets the scan interval, the network range and the
internet check.

**Home or away in Home Assistant** (MQTT). This works with the add-on and with every other way of running ClarityNet:

1. Install an MQTT broker (the **Mosquitto broker** add-on) and add the **MQTT** integration.
2. In ClarityNet, open Settings > Integrations > **Home Assistant (MQTT)**. Type the broker's address (`localhost` for
   the add-on), a Home Assistant user and its password. Then choose **Test connection** and **Save and turn on**.
3. Turn on **Alert when it joins or leaves** for the phones you want to follow.

Each watched device appears as a device tracker (`home` or `not_home`), with sensors for devices online, new devices
and (with the internet check on) the internet. A phone shows as away after it has been missing for the **Gone after** time. No YAML is needed.
With TLS (port 8883), ClarityNet checks the broker's certificate. For your own sensors, see the [API](api.md#home-assistant-example).

## NAS notes

ClarityNet needs the **host network** on every NAS. Without it, ClarityNet sees only Docker's own network.

- **Synology (Container Manager):** choose Project > Create, choose a folder, and paste the `compose.yaml` above.
- **Unraid:** choose Docker > Add Container. Set Repository to `ghcr.io/lucidarasoft/claritynet:1` and Network Type to
  **Host**, add a path `/data` to a share folder, and put this in **Extra Parameters** (Advanced View):
  `--cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true --read-only --tmpfs /tmp`
- **TrueNAS SCALE:** choose Apps > Discover Apps > Install via YAML, and paste the `compose.yaml` with `/data` on a dataset.

## Sign-in, 2FA and family view

- **Password.** Only the owner can open the dashboard. Settings > Security > **Password** changes it, and every other
  device is then signed out. Settings > Security > **Signed in** lists every signed-in device with its address and
  when it was last used. Sign out any device you do not know. **Activity** lists sign-ins and security changes of the last 90 days.
- **Wrong passwords.** After 5 in 15 minutes, a device waits 30 seconds, then longer each time (up to 15 minutes).
- **Two-step verification (2FA).** Settings > Security > **Two-step verification (2FA)** adds a code from an
  authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Aegis) after your
  password. Scan the QR code, type one code, and save the 10 recovery codes.
- **Family view.** Settings > Family view gives your family a password of their own. They see every device, its
  history and Insights, and can use **Ping now**. They cannot rename devices, scan or change settings.
- **Password asked again.** ClarityNet asks for your password again before it makes a new access token or a family
  password, and before it turns on two-step verification.
- **Forgot the password?** On the server, run `claritynet --set-password` (in Docker, `docker exec -it claritynet
  claritynet --set-password`). Every device is then signed out, and every wait after wrong passwords ends.
- **Docker secrets.** `--password-file FILE` (or `CLARITYNET_PASSWORD_FILE`) sets the password if no password is set yet.

The command line on the server (`--quit`, a second start) works without a password. The desktop version never asks
for one.

## Who can open it

- Only devices on your home network get an answer: private ranges, link-local and the 100.64.0.0/10 range of VPNs
  like Tailscale. Others get "Not allowed". `--allow-from 192.168.1.0/24` answers only that range. Put a comma between
  several ranges. The server itself can always open it.
- The page opens only by a name ClarityNet knows (this blocks a web attack called DNS rebinding). To add your own name, use
  `--host-name nas.home`.
- `--listen 127.0.0.1` makes it open only on the server itself (for a reverse proxy). `--listen ::` adds IPv6.
- If the port is busy, ClarityNet does not start, and it says why. Choose another port with `--port`. ClarityNet does
  not move to another port by itself, so your bookmarks keep working.

## Remote access

Use a VPN, such as [Tailscale](https://tailscale.com) (the easiest, free for home use) or WireGuard. Install it on the server
and on each phone or computer you use, then open the server's VPN address, for example `http://100.101.102.103:8765`.

**Never forward the port on your router.** That puts the dashboard on the open internet, where attackers try passwords
all the time. A VPN lets only your own devices in.

## HTTPS

At home and over a VPN, traffic is already private. HTTPS adds safety on a shared network, and the browser shows a
lock. Over plain HTTP from another device, the sign-in page says **Not encrypted**. There are two ways to use HTTPS:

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
certificate loads automatically within 5 minutes. To load it at once, run `docker kill -s HUP claritynet` (without
Docker, `kill -HUP <process id>`). A self-signed certificate works, but browsers warn about it.

### Behind a reverse proxy (Caddy, Nginx, tailscale serve)

Start ClarityNet so that it listens only on that computer, and trusts the proxy to give the visitor's real address:

```
claritynet --server --listen 127.0.0.1 --trusted-proxy 127.0.0.1 --host-name nas.home
```

In Docker, put `CLARITYNET_LISTEN: "127.0.0.1"`, `CLARITYNET_TRUSTED_PROXY: "127.0.0.1"` and
`CLARITYNET_HOST_NAME: "nas.home"` under `environment`. Behind a proxy, every device needs the setup code at the
first start, also the server itself.

**Caddy** (`Caddyfile`):

```
nas.home {
    tls internal
    reverse_proxy 127.0.0.1:8765
}
```

`tls internal` makes a certificate with Caddy's own certificate authority. Install its root certificate on your devices
(`caddy trust`), or use a real domain name.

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

Keep all four `proxy_set_header` lines. Without them, ClarityNet sees every visit as coming from the proxy.

**tailscale serve:** run `tailscale serve --bg 8765` on the server. It shows an address like
`https://pi.tail1234.ts.net`. Allow that name with `--host-name pi.tail1234.ts.net`.

If you forget `--trusted-proxy`, the log says so once. ClarityNet never sends HSTS, so the dashboard still opens over HTTP
if you stop using HTTPS later.

## Move your data

If you started on a laptop, you can move your device names, groups, notes and history to the server:

1. On the old copy, open Settings > Data and backup > **Download backup**.
2. On the server, open Settings > Data and backup > **Restore from backup** > **Choose file**.
3. Choose **Add to what's here** or **Replace everything**. **Add to what's here** fills in only names that are empty,
   and joins the history. Tick **Also restore settings** to also bring the scan times, alert rules and quiet hours.

Passwords, sign-ins, access tokens and alert channels are never in a backup. Set them again on the server.

To restore from the command line, stop ClarityNet, then run `claritynet --restore claritynet-backup-2026-12-02.json`
(add `--replace` to replace everything). In Docker, copy the file into the `claritynet` folder, then run
`docker compose stop`, `docker compose run --rm claritynet --restore /data/claritynet-backup-2026-12-02.json` and
`docker compose up -d`.

## Environment variables

Every option can also be set with an environment variable. This is useful in Docker or a service. An option on the
command line wins over its variable. A wrong value stops ClarityNet at once, and it says why. `claritynet --help` names the variable next to each option.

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

`CLARITYNET_INSTALL` is set by the Docker image, the Home Assistant add-on and `--service on`, so that updates work
the right way. Settings > Data and backup shows which settings came from variables (only the names, never the values).

## Health check and logs

`http://<server>:8765/healthz` answers `{"ok": true}` while scans work. It answers 503 with a short reason when the
last scan failed, or when no scan finished for 3 scan intervals (at least 15 minutes). When a new version is out it adds
`"update": "1.2.0"` (and `"update_level": "critical"` for a security fix). It shares no device data and needs no
sign-in, so Uptime Kuma or Docker's health check can use it.

Log lines look like `date time  LEVEL  message`, with the level INFO, WARN or ERROR. They go to standard output, where
Docker and systemd keep them. The log shows the start, each scan, settings changed (names only), alert channels added
or failing, updates, and the stop.

## Troubleshooting

**No devices, and "Scan failed: ClarityNet runs inside Docker's own network".** Add `network_mode: host` (or
`--network host`), then `docker compose up -d`. Docker Desktop (Windows, macOS) cannot do this, so install ClarityNet
the normal way there.

**Phones show no names.** In Find a device, the status says "Watching" instead of "Listening and watching". In Docker, keep
`cap_add: [NET_RAW, NET_BIND_SERVICE]`. Without Docker on Linux, this needs root (administrator) rights. A firewall on the
server must let in UDP port 67.

**"That password is not right."** Set a new password on the server with `docker exec -it claritynet claritynet
--set-password`. Without Docker, use `claritynet --set-password`, and for a Linux service, `sudo claritynet --set-password`.

**Lost the phone with the authenticator app.** Sign in with a recovery code (**Use a recovery code**), then turn
two-step verification (2FA) off and on again with the new phone. If you have no recovery codes, run this on the server:
`claritynet --set-password --reset-two-step` (in Docker, `docker exec -it claritynet claritynet --set-password
--reset-two-step`).

**The two-step code is always wrong.** The server and the phone must agree on the time (within a minute). Check the
server's clock (`timedatectl` on Linux) and the phone's automatic time.

**"Too many tries. Try again in 0:30."** Wait, or run `--set-password` on the server. It ends every wait.

**Wrong times in the log or in alerts.** Set `TZ` to your time zone (for example `TZ: Asia/Colombo`), then
`docker compose up -d`. Without `TZ`, times are UTC.

**"Port 8765 is in use by another program."** In Docker, add `CLARITYNET_PORT: "9000"` under `environment`. Without
Docker, use `--port 9000`.

**"Unknown address. Start ClarityNet with --host-name <name> to allow it."** Add that name with
`CLARITYNET_HOST_NAME: "nas.home"` (or `--host-name nas.home`).

**"Not allowed. ClarityNet answers only devices on your home network."** Use the VPN, or add the range with
`CLARITYNET_ALLOW_FROM: "192.168.1.0/24"` (or `--allow-from`).

**"Connection was reset" after HTTPS was turned on.** That port now uses only HTTPS, so open the `https://` address.

**"HTTPS can't start: ..."** ClarityNet cannot read the certificate or the key, or they do not belong together. Check
both paths (in Docker, the paths inside the container) and that the key has no password.

**Windows: "Windows did not accept the task that starts the server."** On a work computer, a policy may block tasks
that run while nobody is signed in. If an administrator approved it for your standard account, Windows may also refuse
a task for another account. Then ask your administrator, or run `claritynet --server` while you are signed in.

**Windows: "Not turned on. Windows approval was not given."** Try again and choose **Yes** in the Windows prompt. The
prompt may be waiting in the taskbar. Look for a flashing shield icon.

**Windows: `claritynet` is not found.** Open a new terminal after you install (the installer adds `claritynet` to
the PATH). If you installed with `pip`, use `py -m claritynet`.

**Windows or Mac: `--service status` says "not running".** Restart the computer, or run `claritynet --service on`
again. On a Mac, you can also run `sudo launchctl kickstart system/com.lucidarasoft.claritynet.server`.

**Other problems.** The log (`docker logs claritynet`, `journalctl -u claritynet`) says what happened. Open an
[issue](https://github.com/lucidarasoft/clarity-net/issues) with the step and the message.

## Updates

Settings > About and updates shows when a new version is out. Every update is signed by LucidaraSoft and checked before it
installs, and your data is kept. With **Automatic updates** on, a server installs a new version at night (2 to 5 am,
server time), when no page has been open for 10 minutes. A security fix does not wait. Only the owner can start or
postpone an update.

| Running with | How it updates |
|---|---|
| Docker | `docker compose pull && docker compose up -d` in the folder of `compose.yaml` (with `docker run`, pull the image, remove the container and run the same command again). Set `TZ` so that "night" is your night |
| The Linux service | Automatically. A small helper run by the system downloads, checks, tests and installs it, then starts the service again. To update now, run `sudo claritynet --update`. To see what it did, run `journalctl -u claritynet-update` |
| The single file (`.pyz`) or `pip` in your own environment | Automatically, at night |
| Windows or Mac at boot | See [Windows or Mac at boot](#windows-or-mac-at-boot) |
| `pipx` in your home folder | Settings shows the command, `pipx upgrade claritynet` |
| The Home Assistant add-on | Home Assistant offers each new version |

`CLARITYNET_UPDATE_CHECK=off` stops the daily check. `CLARITYNET_UPDATES=off` keeps the check, but never installs
an update automatically. An alert can notify you when a new version is out (Settings > Alerts > **Notify me when**).

## Security summary

- Only the owner can open the dashboard. The password has at least 15 characters, is set with a one-time code from
  the log, and is kept only as a hash (scrypt). You can also turn on two-step verification (2FA).
- Wrong passwords make a device wait, longer each time.
- ClarityNet answers only devices on your home network (and VPN ranges), and only by names it knows.
- Strict browser security headers stop other websites from reading or changing your data.
- Apps read the [API](api.md) with tokens you can remove at any time, never with your password.
- No account, no cloud. Alerts go only to the channels you add.
- Docker: only two rights, files that cannot change, and an image signed by the LucidaraSoft release job.

For the full list and the check against OWASP ASVS, see [security.md](security.md). To report a problem privately,
see [SECURITY.md](../SECURITY.md).
