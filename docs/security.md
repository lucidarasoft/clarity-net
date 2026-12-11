<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Security of ClarityNet's server mode

What ClarityNet does to keep the dashboard private when it runs as a server (`--server`, Docker), and a short
manual check against [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
Level 2 for authentication, sessions and the web front end. The desktop version listens on this computer only
(127.0.0.1) and has no sign-in.

To report a problem privately, see [SECURITY.md](../SECURITY.md).

**Status:** first pass, made with version 1.1 while server mode is still being built (stories of epic #25).
It is checked again, and finished, before 1.1 is released. "Later" names the story that closes the gap.

## In short

| Topic | What ClarityNet does |
|---|---|
| Password | 15 to 128 characters (each character counts once, NFKC), no rules about kinds of characters, refuses common ones, "claritynet" and one repeated character |
| Hash | scrypt (N=2^17, r=8, p=1, 16-byte salt); PBKDF2-SHA256 with 600,000 rounds where scrypt is missing; old values are redone at the next sign-in |
| First start | A one-time setup code (8 letters, 60 minutes) in the server's log; a browser on the server itself doesn't need it |
| Wrong tries | 5 free in 15 minutes per address, then 30 seconds doubling up to 15 minutes; 100 failures in an hour from all addresses slow everyone |
| Sessions | 256-bit random ID; the server keeps only its SHA-256; a new one at every sign-in; 30 days from last use (90 at most) when kept, else 12 hours (24 at most) |
| Cookie | `HttpOnly; SameSite=Strict; Path=/`; under HTTPS `__Host-claritynet_sid` with `Secure` |
| Requests | Data requests need the session, the header `X-ClarityNet: 1` and a matching `Origin`; changes are POST only; no CORS (`OPTIONS` is 405) |
| Access tokens | `cn_` and 32 random bytes, shown once; only the SHA-256 is kept (`tokens.json`), compared in constant time; read only or read and change, never the owner's settings; an end date; wrong ones wait like wrong passwords |
| Alert buttons | "It's mine" on an ntfy alert about one new device: a one-time code (32 random bytes) made when the alert is sent, only its SHA-256 kept (`alerts.json`), for that one device and one action (mark known), once, for 24 hours, at most 500 kept; needs no session; wrong codes wait like wrong passwords; logged in the security log |
| Server at boot | Windows: a scheduled task as the owner's account with no stored password (S4U) and normal rights; macOS: a LaunchDaemon with `UserName` set to the owner (never root); Linux: a systemd service with a user of its own and only two capabilities (ping, DHCP names) |
| HTTPS | Only with the owner's certificate (`--tls-cert`, `--tls-key`), TLS 1.2 or newer, reloaded when the files change; or a reverse proxy named with `--trusted-proxy` (only its `X-Forwarded-*` headers count); no HSTS |
| Security log | Sign-ins, wrong tries, sign-outs, password, token and alert place changes in `security.json`, 90 days or 500 entries; nothing secret; optional alert for a sign-in from a new device |
| Who may connect | Home network ranges and VPN ranges by default (`--allow-from` replaces them); only known host names (blocks DNS rebinding) |
| Headers | CSP with a per-page nonce, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, CORP, `Permissions-Policy`, `Cache-Control: no-store`, `Server: claritynet` |
| Limits | Request body 16 KB, 30-second socket timeout, 64 connections at once |
| Files | `auth.json`, `sessions.json`, `tokens.json`, `secrets.json`, `security.json` readable only by the owner (0600 on Linux and macOS), written by temp file and rename, never in saved reports |
| Logs | Never passwords, used setup codes, session IDs, tokens or secret addresses; webhook addresses without their path |
| Alerts out | HTTPS with the certificate checked and no redirects followed; tokens in headers or (Telegram) the address, never in messages or logs; email with STARTTLS or SSL and the certificate checked ("None" only when chosen, with a warning); device names sent as plain text (no Markdown or HTML, Discord mentions off) |
| Updates | Signed with Ed25519 by the release job; checked (signature, size, SHA-256) before anything installs. Only the owner starts one (no token). The Linux service asks a root helper that checks and downloads by itself; from the service it reads only the request time and the automatic update choices, never a path, version or file |
| Docker | Two capabilities (`NET_RAW`, `NET_BIND_SERVICE`), `no-new-privileges`, read-only files, image signed with cosign, SBOM and provenance |
| Home Assistant panel | The add-on's panel (ingress) counts as the owner only on a request from the Supervisor's address (looked up by its name `supervisor`, never fixed) with a valid `X-Ingress-Path`; the same header from anyone else changes nothing; no cookie there; framing allowed only by the same site (`frame-ancestors 'self'`) and only in the panel; ClarityNet's own port still asks for the password |
| Home Assistant (MQTT) | Only to the broker the owner sets; TLS checks the broker's certificate and name; the password in `secrets.json` (shown as `••••`), never in backups, saved reports or logs; never subscribes, so nothing can be sent to ClarityNet that way |

## ASVS 5.0 Level 2 check

Result: **Pass**, **Partial** (works, with a known gap) or **Later** (a planned story).

### V6 Authentication

| Requirement (short) | Result | Notes |
|---|---|---|
| Passwords of at least 8 characters (15 recommended), up to at least 64 | Pass | 15 to 128 |
| No composition rules, no forced changes | Pass | |
| Any printable character, Unicode, no cutting, no changes except NFKC | Pass | |
| Paste and password managers work; a way to show the password | Pass | `autocomplete` set; **Show** button |
| Refuse common passwords | Partial | A short built-in list (33 entries) plus rules; ASVS asks for the top 3,000. A bigger list is a candidate for a later story |
| Changing the password needs the current one | Pass | Settings > Security |
| No default password; first set-up protected | Pass | Setup code from the log, 60 minutes |
| Same message for every failed sign-in | Pass | "That password is not right." |
| Limits on guessing | Pass | Per address and for all addresses, with `Retry-After` |
| Safe recovery of a forgotten password | Pass | Only on the server: `claritynet --set-password`; no e-mail or questions |
| Passwords stored with a slow, salted hash | Pass | scrypt, see above |
| Tell the owner about changes to sign-in details | Pass | Settings > Security > Activity (#35); an optional alert for a sign-in from a new device |
| Multi-factor authentication | Pass | Two-step sign-in (#39): TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step either side), a code works once, 10 recovery codes stored as hashes; wrong codes count as wrong tries; owner only |
| Least privilege for other users | Pass | Family view (#38): a read-only role; every change route answers 403 except Ping now (an allow-list), and its state holds no alert places or file paths |

### V7 Session management

| Requirement (short) | Result | Notes |
|---|---|---|
| Session IDs from a secure random source, at least 128 bits | Pass | 256 bits (`secrets.token_urlsafe(32)`) |
| Checked on the server; only a hash stored | Pass | SHA-256 in `sessions.json` |
| A new session ID at sign-in | Pass | |
| Idle and absolute time-outs, on the server | Pass | See above |
| Sign-out ends the session on the server | Pass | |
| Other sessions end after a password change | Pass | Also after `--set-password` |
| See and end active sessions | Pass | Settings > Security |
| Ask for the password again before sensitive changes | Partial | Asked for a password change and turning two-step off; not for alert places, family view or ending sessions |

### V3 Web front end

| Requirement (short) | Result | Notes |
|---|---|---|
| Cookies `HttpOnly` and `SameSite` | Pass | `SameSite=Strict` |
| Cookies `Secure` with the `__Host-` prefix | Pass | Under HTTPS (own certificate, or `X-Forwarded-Proto: https` from a trusted proxy). Plain HTTP at home keeps `claritynet_sid` |
| HSTS | Partial | Not sent on purpose: the certificate is the owner's own and may go away; the dashboard must still open over HTTP then |
| Content Security Policy without `unsafe-inline` scripts | Pass | Nonce per page; `style-src` allows inline styles |
| Framing refused | Pass | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| `nosniff`, Referrer-Policy | Pass | |
| Cross-site request forgery blocked | Pass | `SameSite=Strict`, custom header, `Origin` check |
| No CORS for other origins | Pass | No `Access-Control-*` headers; `OPTIONS` 405 |
| Host header checked (DNS rebinding) | Pass | Exact list, else 400 |
| Text from the network shown as text | Pass | Escaped in the page, and the CSP blocks scripts |
| No scripts, fonts or images from other sites | Pass | Everything is inside the page |
| Cross-Origin-Opener-Policy | Pass | Sent for `localhost` and under HTTPS; browsers ignore it on plain HTTP addresses, so it is left out there |

### Related chapters, in short

| Chapter | Result | Notes |
|---|---|---|
| V12 Secure communication | Partial | TLS 1.2 or newer with the owner's certificate, or a trusted reverse proxy (#36). Plain HTTP stays the default at home ("Not encrypted" on the sign-in page); the guide says to use a VPN from outside |
| V16 Logging and errors | Pass | No secrets in logs, no stack traces to the browser; security events in the security log (#35) |
| V4 API | Pass | Body and connection limits, time-outs, POST for changes; tokens with limited rights for other programs (#37) |
| V13 Configuration | Pass | `Server: claritynet` only; standard library only, no outside packages |

## How this was checked

By reading the code and its tests (`tests/test_auth.py`, `tests/test_server.py`, `tests/test_cli.py`), on
2026-12-11, at the start of the Docker and server guide work (#45, #48), and again for the security log, HTTPS and
access tokens (#35, #36, #37). Before the 1.1 release, check every row
again and close or move the gaps.
