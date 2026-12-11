<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Security of ClarityNet's server mode

What ClarityNet does to keep the dashboard private when it runs as a server (`--server`, Docker), and a short
manual check against [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
Level 2 for authentication, sessions and the web front end. The desktop version listens on this computer only
(127.0.0.1) and has no sign-in.

To report a problem privately, see [SECURITY.md](../SECURITY.md).

**Status:** checked for the 1.1 release against the code on `release/1.1` (see the end).

## In short

| Topic | What ClarityNet does |
|---|---|
| Password | 15 to 128 characters (each character counts once, NFKC), no rules about kinds of characters; refuses common ones, runs (`abcdef...`, `12345...`, keyboard rows), one part repeated, and "claritynet" |
| Hash | scrypt (N=2^17, r=8, p=1, 16-byte salt); PBKDF2-SHA256 with 600,000 rounds where scrypt is missing; old values are redone at the next sign-in |
| First start | A one-time setup code (8 letters, 60 minutes) in the server's log; a browser on the server itself doesn't need it |
| Asked again | The owner password again before a change that lets someone in: a new password, a new access token, a family password, two-step verification (2FA) on or off |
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

Result: **Pass**, **Fixed** (a gap the first pass found, closed for 1.1) or **N/A** (does not apply, with the reason).

### V6 Authentication

| Requirement (short) | Result | Notes |
|---|---|---|
| Passwords of at least 8 characters (15 recommended), up to at least 64 | Pass | 15 to 128 |
| No composition rules, no forced changes | Pass | |
| Any printable character, Unicode, no cutting, no changes except NFKC | Pass | |
| Paste and password managers work; a way to show the password | Pass | `autocomplete` set; **Show** button |
| Refuse common and context-specific passwords | Fixed, in part | Runs, repeated parts, a short list of long common ones and "claritynet" are refused. Not a full top-3,000 list of breached 15+ character passwords: that list is a download, left for the owner to decide |
| Check against breached passwords | N/A | It would need an outside service or a large list; ClarityNet sends nothing to other sites. The 15-character minimum and the rules above stand in |
| Changing the password needs the current one | Pass | Settings > Security |
| No default password; first set-up protected | Pass | Setup code from the log, 60 minutes |
| Same message for every failed sign-in; no account list | Pass | "That password is not right."; one owner, no user names to guess |
| Limits on guessing | Pass | Per address and for all addresses, with `Retry-After`; wrong codes and tokens count too |
| Safe recovery of a forgotten password | Pass | Only on the server: `claritynet --set-password`; no e-mail or questions |
| Passwords stored with a slow, salted hash | Pass | scrypt, see above |
| Tell the owner about changes to sign-in details | Pass | Settings > Security > Activity; an optional alert for a sign-in from a new device |
| Multi-factor authentication | Pass | Two-step verification: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step either side), each code works once; owner only |
| Recovery codes stored with a salted slow hash (they have under 112 bits) | Fixed | 10 codes of 50 bits, each kept as scrypt with one 16-byte salt per set (was SHA-256) |
| Least privilege for other users | Pass | Family view: a read-only role; every change route answers 403 except Ping now (an allow-list), and its state holds no alert places or file paths |
| Federated sign-in (OAuth, OIDC, SAML) | N/A | Not offered |

### V7 Session management

| Requirement (short) | Result | Notes |
|---|---|---|
| Session IDs from a secure random source, at least 128 bits | Pass | 256 bits (`secrets.token_urlsafe(32)`) |
| Checked on the server; only a hash stored | Pass | SHA-256 in `sessions.json` |
| A new session ID at sign-in | Pass | |
| Idle and absolute time-outs, on the server | Pass | See above |
| Sign-out ends the session on the server, and is easy to find | Pass | Settings > Security (and Settings > Family view for a family session) |
| Other sessions end after a password change; the option after other sign-in changes | Pass | Password: every other device is signed out (also after `--set-password`). Two-step on or off: **Sign out everywhere else** |
| See and end active sessions | Pass | Settings > Security |
| Ask for the password again before changes to how anyone signs in | Fixed | Now also for a new access token, a family password and turning two-step on (before: only a password change and two-step off). Ending sessions and turning family view off only take access away, so they don't ask. In Home Assistant's panel with no password set yet there is none to ask |

### V3 Web front end

| Requirement (short) | Result | Notes |
|---|---|---|
| Cookies `HttpOnly` and `SameSite` | Pass | `SameSite=Strict`, `Path=/` |
| Cookies `Secure` with the `__Host-` prefix | Pass | Under HTTPS (own certificate, or `X-Forwarded-Proto: https` from a trusted proxy). Plain HTTP at home can't keep a `Secure` cookie, so it stays `claritynet_sid` there |
| HSTS | N/A | Not sent on purpose: the certificate is the owner's own and may go away; the dashboard must still open over HTTP then |
| Content Security Policy without `unsafe-inline` scripts | Pass | Nonce per page, `default-src 'none'`; `style-src` allows inline styles |
| Framing refused | Pass | `frame-ancestors 'none'` and `X-Frame-Options: DENY`; only Home Assistant's panel allows its own site |
| `nosniff`, Referrer-Policy | Pass | |
| Answers can't show in the wrong context | Pass | JSON with its content type, `nosniff`, and a CSP with no scripts on anything but the page |
| Cross-site request forgery blocked | Pass | `SameSite=Strict`, custom header, `Origin` check; changes are POST only, GET never changes anything |
| No CORS for other origins | Pass | No `Access-Control-*` headers; `OPTIONS` 405 |
| Host header checked (DNS rebinding) | Pass | Exact list, else 400 |
| Text from the network shown as text | Pass | Escaped in the page, and the CSP blocks scripts |
| No scripts, fonts or images from other sites | Pass | Everything is inside the page |
| Cross-Origin-Opener-Policy | Pass | Sent for `localhost` and under HTTPS; browsers ignore it on plain HTTP addresses, so it is left out there |
| `postMessage` and redirects only to known places | N/A | The page uses neither |

### Related chapters, in short

| Chapter | Result | Notes |
|---|---|---|
| V12 Secure communication | Pass | TLS 1.2 or newer with the owner's certificate, or a trusted reverse proxy. Plain HTTP at home is the owner's choice: the sign-in page says "Not encrypted", and the guide says to use a VPN from outside |
| V16 Logging and errors | Pass | No secrets in logs, no stack traces to the browser; security events in the security log |
| V4 API | Pass | Body and connection limits, time-outs, POST for changes; tokens with limited rights for other programs |
| V13 Configuration | Pass | `Server: claritynet` only; standard library only, no outside packages |

## How this was checked

By reading the code and its tests (`tests/test_auth.py`, `tests/test_server.py`, `tests/test_cli.py`) on `release/1.1`,
2026-12-11, after every story of epic #25 was in. Fixed in the same check: the password asked again for a new
access token, a family password and two-step on; recovery codes kept as a salted scrypt hash; runs and repeated
parts refused as passwords. Each fix has a test.
