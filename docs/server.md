<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Run ClarityNet all day

This guide sets up ClarityNet on a computer that stays on, so you can open the dashboard from any phone or
laptop at home and get alerts on your phone. It takes about 10 minutes.

Contents: [Pick a way](#pick-a-way) | [Docker in 3 steps](#docker-in-3-steps) |
[Linux service](#linux-service) | [Windows or Mac at boot](#windows-or-mac-at-boot) | [Home Assistant](#home-assistant) | [First sign-in](#first-sign-in) | [Move your data](#move-your-data) | [Phone alerts](#phone-alerts) | [Away from home](#away-from-home) |
[HTTPS](#https) | [NAS notes](#nas-notes) | [Problems and fixes](#problems-and-fixes) | [Updates](#updates) |
[Security in short](#security-in-short)

## Pick a way

| You have | Use |
|---|---|
| A Raspberry Pi, NAS or Linux server with Docker | [Docker](#docker-in-3-steps) (easiest) |
| A Linux computer without Docker (Raspberry Pi OS, Debian, Ubuntu) | The [Linux service](#linux-service): one command |
| A Windows PC or Mac that stays on | Install ClarityNet as usual, then [run it at boot](#windows-or-mac-at-boot): one command, or a tick in the Windows installer |
| Home Assistant OS | The [Home Assistant add-on](#home-assistant): open it from Home Assistant's sidebar |

Docker works on **Linux hosts only**. Docker Desktop on Windows and macOS runs containers inside a small virtual
machine, so ClarityNet can't see your devices there. Use the normal install on those systems.

## Docker in 3 steps

1. Make a folder (for example `claritynet`) and save this as `compose.yaml` in it
   (the same file is in the repository: [compose.yaml](../compose.yaml)). Set `TZ` to your time zone, for example
   `Asia/Colombo` ([list of time zones](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones)).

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

2. Start it in that folder:

   ```
   docker compose up -d
   ```

3. Read the address and the setup code:

   ```
   docker logs claritynet
   ```

   Look for these lines (your address and code differ):

   ```
   2026-12-11 14:05:11  INFO  Dashboard: http://192.168.1.20:8765
   2026-12-11 14:05:11  WARN  First start: open http://192.168.1.20:8765 and enter the setup code K7QD-3MZP
   ```

Then go on with [First sign-in](#first-sign-in).

**Without compose**, one command does the same:

```
docker run -d --name claritynet --network host --restart unless-stopped \
  -e TZ=Etc/UTC -v "$PWD/claritynet:/data" \
  --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
  --security-opt no-new-privileges:true --read-only --tmpfs /tmp \
  ghcr.io/lucidarasoft/claritynet:1
```

**Good to know**

- Your data stays in the `claritynet` folder next to `compose.yaml`. It survives restarts and new images.
- The image runs with only two rights: `NET_RAW` (ping) and `NET_BIND_SERVICE` (hearing the names phones give when
  they join, on port 67). Its files can't be changed while it runs.
- A different port: add `CLARITYNET_PORT: "9000"` under `environment` (not `--port`, so the health check follows).
- Every option has a variable, for example `CLARITYNET_EVERY: "15"`. `docker exec claritynet claritynet --help`
  lists them.
- `docker ps` shows `healthy` once ClarityNet works (it calls `/healthz` every minute).
- Check that the image is ours (optional, needs [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

  ```
  cosign verify ghcr.io/lucidarasoft/claritynet:1 \
    --certificate-identity https://github.com/lucidarasoft/clarity-net/.github/workflows/release.yml@refs/heads/main \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

## Linux service

Without Docker, ClarityNet can run as a system service on any Linux that uses systemd (Raspberry Pi OS, Debian,
Ubuntu and most others). It starts at every boot, starts again after a crash, and runs as a user of its own with only
two rights: ping, and hearing the names phones give when they join.

1. Install ClarityNet so every user on the computer can read it (the service's own user too):

   ```
   sudo pipx install --global claritynet
   ```

   (pipx 1.5 or newer.) Or put the one file, `claritynet.pyz` from the
   [releases](https://github.com/lucidarasoft/clarity-net/releases), in `/opt/claritynet/` and use
   `sudo python3 /opt/claritynet/claritynet.pyz` in place of `sudo claritynet` below.

2. Add the service:

   ```
   sudo claritynet --service on
   ```

   It prints the address to open, for example `Dashboard: http://192.168.1.20:8765`.

3. Read the setup code, then go on with [First sign-in](#first-sign-in):

   ```
   journalctl -u claritynet
   ```

**Other commands**

| Command | What it does |
|---|---|
| `claritynet --service status` | Is it running, on which port, where its data is |
| `sudo claritynet --service on --port 9000` | Another port (run it again any time; it updates the service) |
| `sudo claritynet --service off` | Remove the service. Your data stays in `/var/lib/claritynet` |
| `sudo systemctl restart claritynet` | Start it again |
| `sudo claritynet --set-password` | A new owner password for the service (every device is signed out) |
| `sudo claritynet --update` | Install a new version now (it also updates itself, see [Updates](#updates)) |
| `journalctl -u claritynet -f` | Follow its log |

**Good to know**

- Its data is in `/var/lib/claritynet`. After `--service off`, delete it with
  `sudo rm -r /var/lib/claritynet /var/lib/private/claritynet /var/cache/claritynet-update` if you don't need it any more.
- More options: every option has a `CLARITYNET_` variable. Run `sudo systemctl edit claritynet`, add for example

  ```
  [Service]
  Environment=CLARITYNET_HOST_NAME=nas.home
  Environment=CLARITYNET_EVERY=15
  ```

  then `sudo systemctl restart claritynet`.
- A copy you started yourself (`claritynet --server` in a terminal) keeps its own data in your home folder. To take
  its device names to the service, see [Move your data](#move-your-data).
- **"The service can't read ClarityNet's program files"**: ClarityNet is installed in your home folder, which the
  service's user can't open. Install it with `sudo pipx install --global claritynet`, or use the `.pyz` in
  `/opt/claritynet/`.
- **"This system doesn't use systemd"**: use [Docker](#docker-in-3-steps), or start `claritynet --server` with your
  system's own start-up tool.

## Windows or Mac at boot

A family PC or a Mac mini that stays on can run ClarityNet from every start, even before anyone signs in. It runs
as you, keeps your data in your normal ClarityNet folder, and has no tray icon: open it in a browser.

**Windows installer:** on the **Select Additional Tasks** page, tick **Run ClarityNet as a server all the time**.
Windows asks for administrator approval once. The last page says whether it worked.

**Windows, from a terminal:** open Terminal as administrator (right-click it, then **Run as administrator**) and run:

```
claritynet --service on
```

(The installed app: `"%LOCALAPPDATA%\Programs\ClarityNet\ClarityNet.exe" --service on`; for an install for everyone,
`"C:\Program Files\ClarityNet\ClarityNet.exe" --service on`.) It adds a scheduled task that starts ClarityNet a minute
after Windows starts. Windows keeps no password for it, so changing your Windows password changes nothing.

**Mac:**

```
sudo claritynet --service on
```

It adds a LaunchDaemon that starts ClarityNet at every boot, as you (never as root).

Then, on that computer, open `http://127.0.0.1:8765` and choose the owner password (no setup code is needed on the
computer itself). On your phone, open the address it printed (for example `http://192.168.1.20:8765`); Settings >
General shows it too.

| Command | What it does |
|---|---|
| `claritynet --service status` | Is it running, on which port |
| `claritynet --service on --port 9000` | Another port (run it again any time) |
| `claritynet --service off` | Remove it (as administrator, or with `sudo` on a Mac). Your data stays |

**Good to know**

- Server and sign-in start are one or the other: `--service on` turns off **Start at sign-in**, and turning sign-in
  start on removes the server at boot.
- The computer must not sleep: Windows Settings > System > Power > **Never** (when plugged in); on a Mac, System
  Settings > Energy > **Prevent automatic sleeping**.
- Windows Firewall: the installer's rule (ticked during install) lets phones in. Running from Python (`pip`, `.pyz`)
  instead? Allow that `python.exe` on private networks, or phones can't open the dashboard.
- Updates: the Windows app installed **for me only** updates itself at night. An install **for everyone** needs an
  administrator to approve each update, which nobody can do at night: Settings shows a download link instead. On a
  Mac, the `.pyz` or `pip` copy updates itself at night.
- The Windows task runs without your password, so it can't open shared folders on other computers. ClarityNet
  doesn't need them.

## Home Assistant

**The add-on** (Home Assistant OS, on amd64, arm64 and 32-bit ARM):

1. In Home Assistant, open **Settings > Add-ons > Add-on store**, then the menu (three dots) > **Repositories**.
2. Add `https://github.com/lucidarasoft/clarity-net#home-assistant`.
3. Install **ClarityNet**, choose **Start**, and turn on **Show in sidebar**.

The sidebar panel opens the dashboard with no extra password: Home Assistant has signed you in, and ClarityNet trusts
the panel only from Home Assistant's own Supervisor. ClarityNet's own address (port 8765, for phones and other
computers) still asks for a password: set it in **Settings > Security**, or with the setup code from the add-on's
**Log** tab. The add-on's **Configuration** tab sets the scan interval, the network range and the internet check.

**Home or away in Home Assistant** (MQTT, with the add-on or any other way of running ClarityNet):

1. Install an MQTT broker (the **Mosquitto broker** add-on) and add the **MQTT** integration in Home Assistant.
2. In ClarityNet: **Settings > Connected apps > Home Assistant (MQTT) > Set up**. Type the broker's address (in the
   add-on: `localhost`), a Home Assistant user and its password, then **Test connection** and **Save and turn on**.
3. Turn on **Alert on come and go** for the phones you care about.

Each watched device appears as a device tracker (`home` or `not_home`), with sensors for devices online, new devices
and, with the internet check on, the internet. A phone turns away after it is missing for **Gone after**. When
ClarityNet stops, the entities show as unavailable; turning the integration off removes them. No YAML is needed.
TLS (port 8883) checks the broker's certificate. The broker password is kept in `secrets.json`, never in a backup.

## First sign-in

![Setting up the owner password](server-setup.png)

1. On your phone or laptop, open the address from the log, for example `http://192.168.1.20:8765`.
   `http://<computer name>.local:8765` often works too.
2. Type the setup code from the log. It works for 60 minutes; restart ClarityNet for a new one.
3. Choose a password of at least 15 characters. **Suggest a passphrase** gives four easy words. Save it in your
   password manager, then choose **Save and open**.
4. Other devices sign in with that password. **Keep me signed in** keeps a device signed in for 30 days from its
   last visit.

<img src="server-sign-in.png" alt="Signing in on a phone" width="300">

**On the phone's home screen:** open the dashboard, then on iPhone choose Share > **Add to Home Screen**; on
Android choose the menu (three dots) > **Add to Home screen** (over HTTPS: **Install app**). ClarityNet then opens
full screen with its own icon. After the first sign-in on a phone, a tip shows these steps once; **Got it** hides it
for good on that phone. Over plain HTTP the phone makes a shortcut that works the same; there is no offline mode.

Settings > Security lists every signed-in device. Sign out any you don't know.

## Move your data

Started on a laptop? Take your device names, groups, notes and history to the server:

1. On the old copy: Settings (the gear) > Data > **Download backup**. It saves `claritynet-backup-<date>.json`.
2. On the server: Settings > Data and backup > **Restore from backup** > **Choose file**.
3. Check what is in it, then pick **Add to what's here** (names, groups and notes fill only empty ones; history is
   joined) or **Replace everything**. Tick **Also restore settings** to take the scan times, alert rules and quiet
   hours too.

Passwords, sign-ins, access tokens and alert places are never in a backup: set them again on the server. Only the
owner can download or restore a backup, never an access token. A file up to 5 MB is taken; a cafe week is far less.

**From the command line** (with ClarityNet stopped): `claritynet --restore claritynet-backup-2026-12-02.json` (add
`--replace` to replace). Docker: copy the file into the `claritynet` data folder, then
`docker compose stop`, `docker compose run --rm claritynet --restore /data/claritynet-backup-2026-12-02.json`,
`docker compose up -d`. Linux service: `sudo systemctl stop claritynet`,
`sudo claritynet --restore claritynet-backup-2026-12-02.json`, `sudo systemctl start claritynet`.

## Phone alerts

ClarityNet can tell your phone when a new device joins, a device you watch comes or goes, an important device like
your NAS goes offline, the internet stops answering, or scans keep failing (Settings > Alerts > **Tell me when**).
Alerts can also go to Pushover, Gotify, Telegram, Discord, Slack, Microsoft Teams or email (each form says how to get
what it needs). With [ntfy](https://ntfy.sh), a free app:

1. Install the ntfy app on your phone (App Store or Google Play).
2. In the dashboard, open Settings (the gear) > Alerts > **Send alerts to** > **Add** > **ntfy**.
3. Scan the QR code with your phone (or open the link on it) to subscribe. Keep the long random topic name:
   anyone who knows a topic on ntfy.sh can read it.
4. Choose **Send a test**. Your phone shows the alert in a few seconds.

For a NAS, camera or printer: open the device, turn on **Important** and pick 5, 15 or 60 minutes. A place set to
**Only important** gets just those alerts, the internet and scan problems.

Tapping an alert opens that device in the dashboard. In ntfy, an alert about one new device also has two buttons:
**Open** shows the device, and **It's mine** marks it known without opening anything (each button works once, for
24 hours, and Settings > Security > Activity notes it). When several devices join at once, **Open** shows all new
devices, where **Mark as known** does them in one tap. **Dashboard address for links** must be an address your phone
can open (at home, or over a VPN). Webhooks for Home Assistant and others: see the README,
[Phone alerts](../README.md#phone-alerts).

## Away from home

Use a VPN: [Tailscale](https://tailscale.com) (easiest, free for home use) or WireGuard. Install it on the server
and on your phone, then open the server's VPN address, for example `http://100.101.102.103:8765`. ClarityNet
answers the Tailscale range (100.64.0.0/10) out of the box.

**Never forward the port on your router.** That puts the dashboard on the open internet, where people try
passwords all day and look for new weak spots. A VPN lets only your own devices in.

## HTTPS

At home and over Tailscale or WireGuard, traffic is already private: the VPN encrypts it. HTTPS adds safety on a
shared network, and the browser shows a lock. Over plain HTTP from another device, the sign-in page says
**Not encrypted**. Pick one way:

### Your own certificate

Give ClarityNet a certificate and its key (PEM files, the key without a password), for example from Tailscale
(`tailscale cert pi.tail1234.ts.net` writes both) or Let's Encrypt:

```
claritynet --server --tls-cert /etc/ssl/pi.crt --tls-key /etc/ssl/pi.key --host-name pi.tail1234.ts.net
```

In Docker, put the files in a `certs` folder next to `compose.yaml` and add under `environment` and `volumes`:

```yaml
      CLARITYNET_TLS_CERT: /certs/pi.crt
      CLARITYNET_TLS_KEY: /certs/pi.key
      CLARITYNET_HOST_NAME: "pi.tail1234.ts.net"
    volumes:
      - ./certs:/certs:ro
```

Then open `https://pi.tail1234.ts.net:8765`. That port then speaks only HTTPS (TLS 1.2 or newer). A renewed
certificate is loaded by itself within 5 minutes, or at once with `docker kill -s HUP claritynet` (without Docker:
`kill -HUP <process id>`). A self-signed certificate works, but browsers warn about it.

### Behind a reverse proxy (Caddy, Nginx, tailscale serve)

The proxy speaks HTTPS and passes each visit to ClarityNet on the same computer. Start ClarityNet so it listens on
that computer only and trusts the proxy to tell the visitor's real address:

```
claritynet --server --listen 127.0.0.1 --trusted-proxy 127.0.0.1 --host-name nas.home
```

Docker: `CLARITYNET_LISTEN: "127.0.0.1"`, `CLARITYNET_TRUSTED_PROXY: "127.0.0.1"` and `CLARITYNET_HOST_NAME: "nas.home"`
under `environment`. With `--trusted-proxy`, waits after wrong passwords and Settings > Security show each device's
own address, and the sign-in cookie is the HTTPS kind. Headers like `X-Forwarded-For` from any other address change
nothing. Behind a proxy every device needs the setup code at the first start, the server itself too (the code is
in the log).

**Caddy** (`Caddyfile`; Caddy sends the needed headers by itself):

```
nas.home {
    tls internal
    reverse_proxy 127.0.0.1:8765
}
```

`tls internal` makes a certificate with Caddy's own authority: install its root on your devices (`caddy trust` on
the server), or use a real domain name.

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

Keep all four `proxy_set_header` lines: without them ClarityNet sees every visit as the proxy, and the browser's
own name can't be checked.

**tailscale serve:** run `tailscale serve --bg 8765` on the server. It shows an address like
`https://pi.tail1234.ts.net`; allow that name with `--host-name pi.tail1234.ts.net`. Only your own devices on the
tailnet can open it.

If you start a proxy on the server but forget `--trusted-proxy`, the log says once: "A reverse proxy on this
computer sends requests here. Start ClarityNet with --trusted-proxy 127.0.0.1 ...". ClarityNet never sends HSTS, so
the dashboard still opens over HTTP if you stop using HTTPS later.

## NAS notes

ClarityNet needs the **host network** on every NAS. Without it, it sees only Docker's own network.

- **Synology (Container Manager):** Project > Create, choose a folder, and paste the `compose.yaml` above. The
  line `network_mode: host` is the host network.
- **Unraid:** Docker > Add Container. Repository `ghcr.io/lucidarasoft/claritynet:1`, Network Type **Host**, add a
  path `/data` to a share folder, and put
  `--cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE --security-opt no-new-privileges:true --read-only --tmpfs /tmp`
  in **Extra Parameters** (Advanced View).
- **TrueNAS SCALE:** Apps > Discover Apps > Install via YAML (custom app), and paste the `compose.yaml` above with
  the `/data` folder on one of your datasets.

## Problems and fixes

**No devices, and the page says "Scan failed":**
"ClarityNet runs inside Docker's own network and can't see your devices. Start it with --network host (in
compose.yaml: network_mode: host)."
Add `network_mode: host` (or `--network host`), then `docker compose up -d`. On Docker Desktop (Windows, macOS)
this can't work; install ClarityNet normally instead.

**Phones show no names.** In Find it, the status says "Watching" instead of "Listening and watching": ClarityNet
can't hear the names phones give when they join. In Docker, keep `cap_add: [NET_RAW, NET_BIND_SERVICE]`. Without
Docker on Linux, this needs administrator rights. A firewall on the server must let in UDP port 67.

**Locked out: "That password is not right."** Set a new password on the server. Every device is then signed out.

```
docker exec -it claritynet claritynet --set-password
```

Without Docker: `claritynet --set-password` (a Linux service: `sudo claritynet --set-password`).

**Lost the phone with the authenticator app.** Sign in with one of your recovery codes ("Use a recovery code"), then
turn two-step verification (2FA) off and on again in Settings > Security with the new phone. No recovery codes either? On the
server: `claritynet --set-password --reset-two-step` (Docker: `docker exec -it claritynet claritynet --set-password
--reset-two-step`). It sets a new password, turns two-step off and signs every device out.

**The two-step code is always wrong.** The server and the phone must agree on the time (within a minute). Check the
server's clock (`timedatectl` on Linux) and the phone's automatic time.

**"Too many tries. Try again in 0:30."** After 5 wrong passwords in 15 minutes, a device waits 30 seconds, then longer each time (up
to 15 minutes). `--set-password` ends every wait.

**Wrong times in the log or in alerts.** Set `TZ` to your time zone (for example `TZ: Asia/Colombo`), then
`docker compose up -d`. Without `TZ`, times are UTC.

**The log says "Port 8765 is in use by another program. Pick another with --port."** In Docker, add
`CLARITYNET_PORT: "9000"` under `environment`. Without Docker: `claritynet --server --port 9000`.

**The page says "Unknown address. Start ClarityNet with --host-name <name> to allow it."** You opened it by a name
ClarityNet doesn't know. Add it: `CLARITYNET_HOST_NAME: "nas.home"` (or `--host-name nas.home`).

**The page says "Not allowed. ClarityNet answers only devices on your home network."** The device is outside the
home ranges. Use the VPN, or name the range: `CLARITYNET_ALLOW_FROM: "192.168.1.0/24"` (or `--allow-from`).

**The browser says "connection was reset" or "page isn't working" after HTTPS was turned on.** That port speaks
only HTTPS now: open `https://` instead of `http://`.

**The log says "HTTPS can't start: ..."** ClarityNet can't read the certificate or the key, or they don't belong
together. Check both paths (in Docker, the paths inside the container) and that the key has no password.

**Windows: "Windows refused schtasks /create."** Run the terminal as administrator. On a work computer, a policy may
block tasks that run while nobody is signed in; ask the person who manages it.

**Windows or Mac: `--service status` says "not running".** Restart the computer, or start it now: on Windows
`schtasks /run /tn ClarityNet` (as administrator), on a Mac `sudo launchctl kickstart system/com.lucidarasoft.claritynet.server`.
Another program on port 8765? Use `--service on --port 9000`.

**Something else.** `docker logs claritynet` shows what happened. Open an
[issue](https://github.com/lucidarasoft/clarity-net/issues) with the step and the message you saw.

## Updates

The dashboard tells you when a new version is out (Settings > About and updates). Every update is signed by
LucidaraSoft and checked before it installs, and your data stays. With **Automatic updates** on, a server installs
a new version at night, from 2 to 5 am server time, when no page has been open for 10 minutes; a security fix
doesn't wait for the night. Only the owner (signed in) can start or postpone an update. An alert can tell you when
a new version is out: Settings > Alerts > **Tell me when** (always on for security fixes).

**Docker.** A container doesn't change itself: a new version is a new image, signed like the first. In the folder of
`compose.yaml`:

```
docker compose pull && docker compose up -d
```

Using `docker run`? Pull the image (`docker pull ghcr.io/lucidarasoft/claritynet:1`), then remove the container and
start it again with the same command as before. Your data in the volume stays. Watchtower is no longer maintained;
we don't recommend it. Set `TZ` so "night" is your night.

**The Linux service.** It updates itself. `--service on` also adds a small helper that the system runs: when you choose
**Update** (or at night with Automatic updates on) it downloads the new version, checks the signature itself,
tests it, installs it (`pipx --global`, or the `.pyz` in `/opt/claritynet/`) and starts the service again. A version
that doesn't start is put back (the `.pyz`). To update now: `sudo claritynet --update`. See what the helper did:
`journalctl -u claritynet-update`.

**The one file (`.pyz`) or `pip` in your own environment.** It updates itself, in the same place, at night.

**Windows or Mac at boot.** The Windows app installed for one user updates itself at night and starts again. An install
for everyone shows a download link (an update needs an administrator's approval). See
[Windows or Mac at boot](#windows-or-mac-at-boot).

**pipx in your home folder.** Settings shows the command: `pipx upgrade claritynet`, then start ClarityNet again.

**Home Assistant add-on.** Home Assistant keeps it up to date: each release reaches the add-on store once its image
is out.

To stop the daily check: `CLARITYNET_UPDATE_CHECK=off` (or `--no-update-check`). `CLARITYNET_UPDATES=off` keeps the
check but never installs by itself.

## Security in short

- Only the owner can open the dashboard: a password of at least 15 characters, set with a one-time code from the
  log. Only a hash of it is kept (scrypt).
- Wrong passwords make a device wait, longer each time.
- ClarityNet answers only devices on your home network (and Tailscale), and only by names it knows.
- Strict browser security headers: other websites can't read or change your data.
- HTTPS with your own certificate or a reverse proxy, if you want it ([HTTPS](#https)).
- Settings > Security > Activity lists sign-ins and security changes of the last 90 days. Apps read the
  [API](api.md) with tokens you can remove at any time, never with your password.
- No account, no cloud. Alerts go only to the places you add.
- Docker: two rights only, files that can't change, and an image signed by our release job.

The full list, and the check against OWASP ASVS: [security.md](security.md). To report a problem privately:
[SECURITY.md](../SECURITY.md).
