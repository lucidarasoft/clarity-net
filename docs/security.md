<!-- ClarityNet by LucidaraSoft (https://lucidarasoft.com) | Author: Oshan Pitigala | SPDX-License-Identifier: Apache-2.0 -->
# Security of ClarityNet's server mode

This page lists what ClarityNet does to keep the dashboard private when it runs as a server (`--server`, Docker). It
also has a short manual check against [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
Level 2 for authentication, sessions and the web front end. The desktop version listens on this computer only
(127.0.0.1) and has no sign-in.

To report a problem privately, see [SECURITY.md](../SECURITY.md).

**Status:** each row below describes the current code. To check it yourself, see [How to check](#how-to-check).

## In short

| Topic | What ClarityNet does |
|---|---|
| Password | 15 to 128 characters (after NFKC, each character counts once). No rules about kinds of characters. It refuses common passwords, runs (`abcdef...`, `12345...`, keyboard rows), one part repeated, and "claritynet" |
| Hash | scrypt (N=2^17, r=8, p=1, 16-byte salt). PBKDF2-SHA256 with 600,000 rounds where scrypt is not available. Old hashes are made again at the next sign-in |
| First start | A one-time setup code (8 letters, valid for 60 minutes) in the server's log. A browser on the server itself does not need it |
| Password asked again | The owner password is asked again before a change that gives someone access: a new password, a new access token, a family password, or turning two-step verification (2FA) on or off |
| Wrong tries | 5 tries in 15 minutes for each address. After that, a wait of 30 seconds that doubles each time, up to 15 minutes. 100 failures in an hour from all addresses slow down everyone |
| Sessions | 256-bit random ID. The server keeps only its SHA-256. A new ID at every sign-in. With **Keep me signed in on this device**: 30 days from last use (90 at most). Without it: 12 hours (24 at most) |
| Cookie | `HttpOnly; SameSite=Strict; Path=/`. Under HTTPS: `__Host-claritynet_sid` with `Secure` |
| Requests | Data requests need the session, the header `X-ClarityNet: 1` and a matching `Origin`. Changes are POST only. No CORS (`OPTIONS` answers 405) |
| Access tokens | `cn_` and 32 random bytes, shown once. Only the SHA-256 is kept (`tokens.json`) and compared in constant time. Read only, or read and change, but never the owner's settings. Each token has an end date. Wrong tokens wait the same as wrong passwords |
| Alert buttons | "It's mine" on an ntfy alert about one new device. A one-time code (32 random bytes) is made when the alert is sent, and only its SHA-256 is kept (`alerts.json`). It works for that one device and one action (mark as known), once, for 24 hours. At most 500 are kept. It needs no session. Wrong codes wait the same as wrong passwords. Each use is in the security log |
| Server at boot | Windows: a scheduled task that runs as the owner's account, with no stored password (S4U) and normal rights. macOS: a LaunchDaemon with `UserName` set to the owner (never root). Linux: a systemd service with its own user and only two capabilities (ping, DHCP names) |
| HTTPS | With the owner's certificate (`--tls-cert`, `--tls-key`): TLS 1.2 or newer, loaded again when the files change. Or with a reverse proxy named in `--trusted-proxy` (only its `X-Forwarded-*` headers count). No HSTS |
| Security log | Sign-ins, wrong tries, sign-outs, and changes to the password, tokens and alert channels, in `security.json` (90 days or 500 entries). Nothing secret. An optional alert for a sign-in from a new device |
| Who may connect | Home network ranges and VPN ranges by default (`--allow-from` replaces them). Only known host names (this blocks DNS rebinding) |
| Headers | CSP with a per-page nonce, `frame-ancestors 'none'`, `nosniff`, `no-referrer`, `X-Frame-Options: DENY`, CORP, `Permissions-Policy`, `Cache-Control: no-store`, `Server: claritynet` |
| Limits | Request body 16 KB, 30-second socket timeout, 64 connections at once |
| Files | `auth.json`, `sessions.json`, `tokens.json`, `secrets.json` and `security.json` can be read only by the owner (0600 on Linux and macOS). They are written to a temp file and renamed, and never go into saved reports |
| Logs | Never passwords, used setup codes, session IDs, tokens or secret addresses. Webhook addresses are logged without their path |
| Alerts out | HTTPS with the certificate checked, and no redirects followed. Tokens go in headers (for Telegram, in the address), never in messages or logs. Email uses STARTTLS or SSL with the certificate checked ("None" only when the owner chooses it, with a warning). Device names are sent as plain text (no Markdown or HTML, Discord mentions off) |
| Updates | Signed with Ed25519 by the release job, and checked (signature, size, SHA-256) before anything is installed. Only the owner can start an update (not a token). The Linux service asks a root helper, which checks and downloads by itself. From the service, the helper reads only the request time and the automatic update choices, never a path, version or file |
| Docker | Two capabilities (`NET_RAW`, `NET_BIND_SERVICE`), `no-new-privileges` and read-only files. The image is signed with cosign and has an SBOM and provenance |
| Home Assistant panel | The add-on's panel (ingress) counts as the owner only for a request from the Supervisor's address (looked up by its name `supervisor`, never fixed) with a valid `X-Ingress-Path`. The same header from anyone else changes nothing. The panel uses no cookie. Framing is allowed only by the same site (`frame-ancestors 'self'`), and only in the panel. ClarityNet's own port still asks for the password |
| Home Assistant (MQTT) | Connects only to the broker the owner sets. TLS checks the broker's certificate and name. The password is kept in `secrets.json` (shown as `••••`), never in backups, saved reports or logs. ClarityNet never subscribes, so nothing can be sent to it that way |

## ASVS 5.0 Level 2 check

Result: **Pass** or **N/A** (does not apply, with the reason).

### V6 Authentication

| Requirement (short) | Result | Notes |
|---|---|---|
| Passwords of at least 8 characters (15 recommended), up to at least 64 | Pass | 15 to 128 |
| No composition rules, no forced changes | Pass | |
| Any printable character, Unicode, no cutting, no changes except NFKC | Pass | |
| Paste and password managers work; a way to show the password | Pass | `autocomplete` set; **Show** button |
| Refuse common and context-specific passwords | Pass | Every 15+ character password among the 100,000 most used (SecLists, `web/common-passwords.txt`), a short list of other long common ones, runs, repeated parts and "claritynet" are refused |
| Check against breached passwords | N/A | It would need an outside service or a large list, and ClarityNet sends nothing to other sites. The 15-character minimum and the rules above are used instead |
| Changing the password needs the current one | Pass | Settings > Security |
| No default password; first set-up protected | Pass | Setup code from the log, 60 minutes |
| Same message for every failed sign-in; no account list | Pass | "That password is not right." There is one owner, so there are no user names to guess |
| Limits on guessing | Pass | For each address and for all addresses, with `Retry-After`. Wrong codes and tokens also count |
| Safe recovery of a forgotten password | Pass | Only on the server, with `claritynet --set-password`. No email or security questions |
| Passwords stored with a slow, salted hash | Pass | scrypt, see above |
| Tell the owner about changes to sign-in details | Pass | Settings > Security > Activity, and an optional alert for a sign-in from a new device |
| Multi-factor authentication | Pass | Two-step verification: TOTP (RFC 6238, SHA-1, 6 digits, 30 s, one step either side). Each code works once. Owner only |
| Recovery codes stored with a salted slow hash (they have under 112 bits) | Pass | 10 codes of 50 bits, each kept as scrypt with one 16-byte salt per set |
| Least privilege for other users | Pass | Family view is a read-only role. Every change route answers 403 except Ping now (an allow-list). Its state has no alert channels or file paths |
| Federated sign-in (OAuth, OIDC, SAML) | N/A | Not offered |

### V7 Session management

| Requirement (short) | Result | Notes |
|---|---|---|
| Session IDs from a secure random source, at least 128 bits | Pass | 256 bits (`secrets.token_urlsafe(32)`) |
| Checked on the server; only a hash stored | Pass | SHA-256 in `sessions.json` |
| A new session ID at sign-in | Pass | |
| Idle and absolute time-outs, on the server | Pass | See above |
| Sign-out ends the session on the server, and is easy to find | Pass | Settings > Security (and Settings > Sign out for a family session) |
| Other sessions end after a password change; the option after other sign-in changes | Pass | Password: every other device is signed out (also after `--set-password`). Two-step on or off: **Sign out everywhere else** |
| See and end active sessions | Pass | Settings > Security |
| Ask for the password again before changes to how anyone signs in | Pass | For a new password, a new access token, a family password and turning two-step on or off. Ending sessions and turning family view off only take access away, so they do not ask. In Home Assistant's panel, before a password is set, there is no password to ask for |

### V3 Web front end

| Requirement (short) | Result | Notes |
|---|---|---|
| Cookies `HttpOnly` and `SameSite` | Pass | `SameSite=Strict`, `Path=/` |
| Cookies `Secure` with the `__Host-` prefix | Pass | Under HTTPS (own certificate, or `X-Forwarded-Proto: https` from a trusted proxy). Plain HTTP at home cannot keep a `Secure` cookie, so the cookie stays `claritynet_sid` there |
| HSTS | N/A | Not sent, on purpose. The certificate is the owner's own and may be removed, and then the dashboard must still open over HTTP |
| Content Security Policy without `unsafe-inline` scripts | Pass | A nonce for each page, and `default-src 'none'`. `style-src` allows inline styles |
| Framing refused | Pass | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Only Home Assistant's panel allows its own site |
| `nosniff`, Referrer-Policy | Pass | |
| Answers cannot show in the wrong context | Pass | JSON with its content type, `nosniff`, and a CSP with no scripts on anything but the page |
| Cross-site request forgery blocked | Pass | `SameSite=Strict`, a custom header and an `Origin` check. Changes are POST only, and GET never changes anything |
| No CORS for other origins | Pass | No `Access-Control-*` headers. `OPTIONS` answers 405 |
| Host header checked (DNS rebinding) | Pass | An exact list. Other host names get 400 |
| Text from the network shown as text | Pass | Escaped in the page, and the CSP blocks scripts |
| No scripts, fonts or images from other sites | Pass | Everything is inside the page |
| Cross-Origin-Opener-Policy | Pass | Sent for `localhost` and under HTTPS. Browsers ignore it on plain HTTP addresses, so it is not sent there |
| `postMessage` and redirects only to known places | N/A | The page uses neither |

### Related chapters, in short

| Chapter | Result | Notes |
|---|---|---|
| V12 Secure communication | Pass | TLS 1.2 or newer with the owner's certificate, or a trusted reverse proxy. Plain HTTP at home is the owner's choice: the sign-in page says "Not encrypted", and the guide says to use a VPN from outside |
| V16 Logging and errors | Pass | No secrets in logs, and no stack traces sent to the browser. Security events go in the security log |
| V4 API | Pass | Body and connection limits, time-outs, and POST for changes. Tokens with limited rights for other programs |
| V13 Configuration | Pass | Only `Server: claritynet`. Standard library only, with no outside packages |

## How to check

Read the code and its tests: `src/claritynet/auth.py` and `src/claritynet/server.py`, with `tests/test_auth.py`,
`tests/test_server.py` and `tests/test_cli.py`. Run the tests with
`python -m unittest discover -s tests`.
