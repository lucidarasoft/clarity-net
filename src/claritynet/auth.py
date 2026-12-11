# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Server mode's sign-in: the owner password (hash, rules, auth.json), the family (viewer) password, two-step verification
(TOTP codes from an app, recovery codes), the one-time setup code, waits after wrong tries (Throttle), sessions
(sessions.json), access tokens for other programs (tokens.json), one-time codes on alert buttons (ActionCodes) and the
security log (security.json). The files are in
the data folder and only this user may read them. No password, session ID, token or recovery code is ever stored: only
a hash of it. The two-step secret is the one thing kept as it is (the app and the server must both know it)."""

import base64
import collections
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import string
import struct
import threading
import time
import unicodedata

from urllib.parse import quote

from .log import log
from .system import owned_like_folder

SCRYPT = (2 ** 17, 8, 1)                          # N, r, p: about 128 MB and a fraction of a second per hash
PBKDF2_ROUNDS = 600_000                           # where Python has no scrypt (an old OpenSSL)
HASHING = threading.BoundedSemaphore(2)           # at most 2 hashes at once: each scrypt needs 128 MB
SHORTEST, LONGEST = 15, 128                       # password length, in characters (code points, after NFKC)
COMMON = frozenset((                              # long passwords still among the first ones guessed (with RUNS, REPEATED)
    "password1234567", "password12345678", "password123456789", "administrator123", "zaq12wsxcde34rfv",
    "correcthorsebatterystaple", "mypasswordismypassword", "thisismypassword", "thequickbrownfoxjumpsoverthelazydog",
))
RUNS = ("012345678901234567890123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm", "azertyuiopqsdfghjklmwxcvbn",
        "qwertzuiopasdfghjklyxcvbnm", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "1q2w3e4r5t6y7u8i9o0p", "zaq1xsw2cde3vfr4bgt5nhy6mju7",
        "qazwsxedcrfvtgbyhnujmikolp")
RUNS += tuple(run[::-1] for run in RUNS)          # a password inside one of these (either way) is a run anyone tries first
REPEATED = re.compile(r"(.+?)\1+", re.S)          # one part said again and again: "abcabcabcabcabc", "kettlekettlekettle"
CODE_LETTERS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"  # 32 letters, none that looks like another (no 0 O 1 I)
CODE_LIFE = 3600                                  # the setup code lasts an hour
FREE_TRIES, TRY_WINDOW = 5, 900                   # wrong tries from one address in 15 minutes that cost nothing,
FIRST_WAIT, LONGEST_WAIT = 30, 900                # then a wait that doubles at each wrong try, up to 15 minutes
ALL_TRIES, ALL_WINDOW = 100, 3600                 # this many wrong tries in an hour from all addresses: everyone waits
MOST_ADDRESSES = 1000                             # addresses the throttle remembers; the least recent go first
DAY, HOUR = 86400, 3600
KEEP_IDLE, KEEP_MOST = 30 * DAY, 90 * DAY         # "Keep me signed in": since last use, and in total
BRIEF_IDLE, BRIEF_MOST = 12 * HOUR, 24 * HOUR     # not kept
SAVE_EVERY = 120                                  # last-used times reach sessions.json at most this often (seconds)
RENEW_AFTER = DAY                                 # a kept session's cookie is sent again (30 more days) after this
MOST_SESSIONS = 100                               # the least recently used go first
RELOAD_EVERY = 10                                 # auth.json is looked at again at most this often (seconds)
COOKIE = "claritynet_sid"
SECURE_COOKIE = "__Host-" + COOKIE                # under HTTPS: the browser sends it only to this exact site, over HTTPS
LOG_MOST, LOG_DAYS = 500, 90                      # the security log keeps the newest 500 entries, 90 days at most
LOG_PAGE = 20                                     # entries Settings > Security > Activity shows at a time
FOLD_WITHIN = HOUR                                # wrong tries from one address this close together are one line
FOLDED = ("failed", "code", "lockout", "token_failed", "code_failed", "action_failed")
TOKEN_RIGHTS = ("read", "change")
TOKEN_DAYS = (30, 90, 365, 0)                     # how long a new token works; 0: until it is removed
MOST_TOKENS = 25
BASE62 = string.digits + string.ascii_letters
WRONG = "That password is not right."
WRONG_CODE = "That code is not right."
SAME_AS_OWNER = "Pick a different password from yours."
SAME_AS_FAMILY = "Pick a different password from the family one."
ROLES = ("owner", "viewer")                       # what a session may do: everything, or look only (family view)
TOTP_STEP, TOTP_DIGITS = 30, 6                    # RFC 6238 as authenticator apps use it: SHA-1, 6 digits, 30 s
TOTP_CODE = re.compile(r"\d{6}")
TWO_STEP_SETUP = 900                              # a secret shown in Settings must be confirmed within this (seconds)
PENDING_LIFE, PENDING_TRIES, MOST_PENDING = 300, 5, 100   # a right password waiting for its code: 5 min, 5 codes
RECOVERY_CODES, RECOVERY_LENGTH = 10, 10
RECOVERY_SCRYPT = (2 ** 14, 8, 1)                 # lighter than for passwords: each code is already 50 random bits
TOO_MANY = "Too many tries."
ACTION_LIFE, MOST_ACTIONS = DAY, 500              # an alert button's code works for a day; this many kept, the oldest go
ACTIONS = ("known",)                              # what an alert button may do: mark its device known ("It's mine")
ALREADY_DONE, TOO_OLD = "Already done.", "This alert is too old."
UNKNOWN_DEVICE = "Browser on unknown system"
BROWSERS = (("Edge", ("Edg/", "EdgA/", "EdgiOS/", "Edge/")), ("Opera", ("OPR/", "Opera")),     # first match wins:
            ("Samsung Internet", ("SamsungBrowser/",)), ("Firefox", ("Firefox/", "FxiOS/")),  # most browsers also say
            ("Chrome", ("Chrome/", "CriOS/")), ("Safari", ("Safari/",)))                      # "Chrome" and "Safari"
SYSTEMS = (("iPhone", ("iPhone",)), ("iPad", ("iPad",)), ("Android", ("Android",)), ("ChromeOS", ("CrOS",)),
           ("Windows", ("Windows",)), ("macOS", ("Macintosh", "Mac OS X")), ("Linux", ("Linux",)))


class Refused(Exception):
    """A setup or sign-in step that did not pass: the HTTP status, the message for the person, the form field it
    is about, and for 429 the seconds to wait."""

    def __init__(self, status, text, field="", wait=0):
        super().__init__(text)
        self.status, self.field, self.wait = status, field, wait


class AuthError(Exception):
    """auth.json can't be used: the server must not start (it never reopens setup on its own)."""


def private_write(path, text):
    """Write a file that only this user may read (0600 on Linux and macOS): a temp file, then a rename,
    so a stop half-way never leaves half a file. Run with sudo in the Linux service's folder, the file goes to the
    service's user (owned_like_folder)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.unlink(missing_ok=True)                  # made again, so the mode below applies
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    owned_like_folder(temp)
    os.replace(temp, path)


# ---- the password ----

def normal(password):
    """The password as it is checked and hashed: NFKC, so the same text typed on another keyboard matches."""
    return unicodedata.normalize("NFKC", password)


@functools.lru_cache(maxsize=1)
def common():
    """COMMON and web/common-passwords.txt (the 15+ character ones among the 100,000 most used, from SecLists, MIT;
    credited in NOTICE). `__loader__` also reads it inside claritynet.pyz."""
    data = __loader__.get_data(os.path.join(os.path.dirname(__file__), "web", "common-passwords.txt")).decode("utf-8")
    return COMMON | {line for line in data.splitlines() if line and not line.startswith("#")}


def check_rules(password):
    """Why this password can't be used, or None. Length counts each character (code point) once; no rules about
    kinds of characters (NIST SP 800-63B), only refusals of what is easy to guess."""
    text = normal(password)
    low = text.casefold()
    if len(text) < SHORTEST:
        return f"Use at least {SHORTEST} characters."
    if len(text) > LONGEST:
        return f"Use at most {LONGEST} characters."
    if len(set(text)) == 1:
        return "Don't repeat a single character."
    if "claritynet" in low:
        return "Leave out the word ClarityNet."
    bare = low.replace(" ", "")
    if REPEATED.fullmatch(bare):
        return "Don't repeat the same part. Try four random words."
    if low in common() or bare in common() or any(bare in run for run in RUNS):
        return "That password is too common. Try four random words."
    return None


def best():
    """The hash to use now: (name, parameters)."""
    return ("scrypt", SCRYPT) if hasattr(hashlib, "scrypt") else ("pbkdf2-sha256", (PBKDF2_ROUNDS,))


def derive(kind, params, salt, password, before=None):
    """The hash. `before` runs once a hashing slot is free and may raise (the throttle), so no hash is made then."""
    with HASHING:
        if before:
            before()
        if kind == "scrypt":
            n, r, p = params
            return hashlib.scrypt(password, salt=salt, n=n, r=r, p=p, maxmem=128 * r * (n + p) + 2 ** 22, dklen=32)
        return hashlib.pbkdf2_hmac("sha256", password, salt, params[0])


def hash_password(password):
    """`algorithm$params$salt$hash`, e.g. `scrypt$131072,8,1$<salt>$<hash>` (base64)."""
    kind, params = best()
    salt = secrets.token_bytes(16)
    done = derive(kind, params, salt, normal(password).encode("utf-8"))
    return "$".join((kind, ",".join(map(str, params)), base64.b64encode(salt).decode(), base64.b64encode(done).decode()))


def parse(stored):
    """(kind, params, salt, hash) from a stored hash; ValueError when it isn't one."""
    kind, params, salt, done = stored.split("$")
    numbers = tuple(int(n) for n in params.split(","))
    if (kind, len(numbers)) not in (("scrypt", 3), ("pbkdf2-sha256", 1)) or kind == "scrypt" and not hasattr(hashlib, "scrypt"):
        raise ValueError(kind)
    return kind, numbers, base64.b64decode(salt, validate=True), base64.b64decode(done, validate=True)


def verify(password, stored, before=None):
    """(right, redo): redo when the hash was made with other values than the ones used now. `before`: see derive."""
    kind, params, salt, done = parse(stored)
    right = hmac.compare_digest(derive(kind, params, salt, normal(password).encode("utf-8"), before), done)
    return right, right and (kind, params) != best()


def write_password(path, password, since=0, field="password", family="", **more):
    """Check the rules, hash and save. Refused (400) with the reason, about `field`; also when it is the family
    password (`family`: its hash), which would sign the family in as the owner. Returns the stored hash.
    `since` and `more`: see save_hash."""
    reason = check_rules(password)
    if reason:
        raise Refused(400, reason, field)
    if family and verify(password, family)[0]:
        raise Refused(400, SAME_AS_FAMILY, field)
    return save_hash(path, hash_password(password), since, **more)


def save_hash(path, stored, since=0, **more):
    """Write the owner password to auth.json (path None: nothing to write). Returns `stored`. `since` (wall-clock
    seconds): sessions that started before it are ended, also by a server that runs in another process
    (--set-password). `more`: other fields to change at the same time (see write_auth)."""
    write_auth(path, password=stored, since=since, **more)
    return stored


def read_auth(path):
    """auth.json as a dict: {} when there is none. ValueError or OSError when it can't be read."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    if not isinstance(data, dict):
        raise ValueError(path.name)
    return data


def write_auth(path, **fields):
    """Change these fields of auth.json and keep the others ("password", "since", "viewer": the family password's
    hash, "two_step": {"secret", "last", "recovery"}); None removes a field. A file that can't be read is written
    again from these fields (only the owner password is ever written to a file that is broken). Path None: nothing."""
    if not path:
        return
    try:
        data = read_auth(path)
    except (OSError, ValueError):
        data = {}
    data.update(fields, version=1)
    private_write(path, json.dumps({key: value for key, value in data.items() if value is not None}))


# ---- two-step verification: codes from an authenticator app (TOTP, RFC 6238) and recovery codes ----

def totp(secret, step):
    """The 6-digit code for one 30-second step: HMAC-SHA-1 of the step number, cut as RFC 4226 says."""
    mac = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF) % 10 ** TOTP_DIGITS).zfill(TOTP_DIGITS)


def check_totp(secret, code, now, last=-1):
    """The step of a right code (this 30 seconds, the one before or the one after, for clocks a little apart), or
    None. A step at or before `last` (a code already used) never passes, so a code works once."""
    typed = re.sub(r"\s", "", code or "")
    if not TOTP_CODE.fullmatch(typed):
        return None
    found, step = None, int(now // TOTP_STEP)
    for at in (step - 1, step, step + 1):         # every one is compared, in constant time
        if hmac.compare_digest(totp(secret, at), typed) and at > last:
            found = at
    return found


def new_secret():
    """A new two-step secret: 20 random bytes (160 bits, as RFC 4226 advises) in base32, as apps take it."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def otp_uri(secret, account):
    """The otpauth:// address the QR code holds: the app shows "ClarityNet" and `account` (the server's name)."""
    return (f"otpauth://totp/ClarityNet:{quote(account, safe='')}?secret={secret}&issuer=ClarityNet"
            f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_STEP}")


def recovery_letters(code):
    """A recovery code as it is hashed: its letters (dashes, spaces and case don't matter)."""
    return re.sub(r"[\s-]", "", code or "").upper().encode("utf-8")


def recovery_keys(codes):
    """What the recovery codes are known by: `kind$params$salt$hash` each, one salt for the set (ASVS 6.5.2: codes
    under 112 bits get a salted password hash), so checking a typed code costs one hash, not ten."""
    kind, params = ("scrypt", RECOVERY_SCRYPT) if hasattr(hashlib, "scrypt") else best()
    salt = secrets.token_bytes(16)
    head = "$".join((kind, ",".join(map(str, params)), base64.b64encode(salt).decode()))
    return [f"{head}${base64.b64encode(derive(kind, params, salt, recovery_letters(code))).decode()}" for code in codes]


def recovery_hash(code, keys):
    """The hash part a typed recovery code has under these keys' values, or "" when none can be read (then no code
    matches; codes from the app still work)."""
    for key in keys:
        try:
            kind, params, salt, _ = parse(key)
        except ValueError:
            continue
        return base64.b64encode(derive(kind, params, salt, recovery_letters(code))).decode()
    return ""


def new_recovery_codes():
    """RECOVERY_CODES codes of RECOVERY_LENGTH letters (50 bits each), shown as XXXXX-XXXXX."""
    codes = ["".join(secrets.choice(CODE_LETTERS) for _ in range(RECOVERY_LENGTH)) for _ in range(RECOVERY_CODES)]
    return [f"{code[:5]}-{code[5:]}" for code in codes]


def two_step_ok(value):
    """True when auth.json's "two_step" can be used."""
    try:
        secret_ok = isinstance(value["secret"], str) and len(base64.b32decode(value["secret"])) >= 10
    except (KeyError, TypeError, ValueError):     # binascii.Error is a ValueError
        return False
    return (secret_ok and type(value.get("last")) is int and isinstance(value.get("recovery"), list)
            and all(isinstance(key, str) for key in value["recovery"]))


# ---- the setup code ----

class SetupCode:
    """The one-time code printed in the log at a first start, so only someone who can read the server's log sets
    the password. 8 letters (40 bits), for an hour. Wrong codes count in the Throttle, like wrong passwords."""

    def __init__(self):
        self.value = "".join(secrets.choice(CODE_LETTERS) for _ in range(8))
        self.made = time.monotonic()

    def __str__(self):
        return f"{self.value[:4]}-{self.value[4:]}"

    def expired(self):
        return time.monotonic() - self.made > CODE_LIFE

    def matches(self, given):
        """True when `given` is the code (spaces, dashes and case don't matter)."""
        typed = re.sub(r"[\s-]", "", given).upper()
        return hmac.compare_digest(typed.encode("utf-8"), self.value.encode("utf-8"))


# ---- waits after wrong tries ----

def place(addr):
    """Where tries come from, as the throttle counts them: the address, or its /64 for IPv6 (one home gets a whole
    /64, so a guesser could use a new address for each try)."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return str(addr)
    if ip.version == 6:
        return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class Throttle:
    """Slows guessing of the password and of codes (setup code now; access tokens and other codes use it too).
    Per address: 5 wrong tries in 15 minutes cost nothing; then each wrong try starts a wait of 30 s, doubling up to
    15 minutes. Quiet for 15 minutes after the last try and wait, or the right password: the address starts fresh.
    100 wrong tries in an hour from all addresses together: everyone waits. Memory only (a restart clears it), monotonic time."""

    def __init__(self):
        self.lock = threading.Lock()
        self.items = collections.OrderedDict()    # place -> {"times", "strikes", "until"}; least recently failed first
        self.all = collections.deque(maxlen=ALL_TRIES)    # times of the last wrong tries from anywhere
        self.all_until = 0.0

    def check(self, addr):
        """Seconds this address must still wait (whole seconds, rounded up), or 0."""
        now = time.monotonic()
        with self.lock:
            item = self.items.get(place(addr))
            until = max(self.all_until, item["until"] if item else 0.0)
        return math.ceil(until - now) if until > now else 0

    def gate(self, addr, field):
        """Refused (429) while this address must wait. `field`: the form field the message is about."""
        wait = self.check(addr)
        if wait:
            raise Refused(429, TOO_MANY, field, wait)

    def failed(self, addr):
        """One wrong try. Past the free ones it starts a wait, and each wait is one log line. Returns the seconds
        this address must now wait, or 0."""
        now, key, wait = time.monotonic(), place(addr), 0
        with self.lock:
            item = self.items.pop(key, None)
            if item is None or now - max(item["times"][-1], item["until"]) >= TRY_WINDOW:   # quiet 15 min after it all: forgiven
                item = {"times": [], "strikes": 0, "until": 0.0}
            item["times"] = [t for t in item["times"] if now - t < TRY_WINDOW][-FREE_TRIES:] + [now]
            self.items[key] = item
            while len(self.items) > MOST_ADDRESSES:
                self.items.popitem(last=False)
            if item["strikes"] or len(item["times"]) >= FREE_TRIES:
                wait = min(LONGEST_WAIT, FIRST_WAIT * 2 ** item["strikes"])
                item["until"], item["strikes"] = now + wait, min(item["strikes"] + 1, 10)
                log("WARN", f"Too many wrong tries from {key}: it must wait {wait} s before the next one.")
            self.all.append(now)
            if len(self.all) == ALL_TRIES and now - self.all[0] < ALL_WINDOW and now >= self.all_until:
                wait = math.ceil(min(LONGEST_WAIT, self.all[0] + ALL_WINDOW - now))
                self.all_until = now + wait
                log("WARN", f"{ALL_TRIES} wrong tries in the last hour from all addresses: everyone must wait {wait} s.")
        return wait

    def passed(self, addr):
        """The right password or code: this address starts fresh."""
        with self.lock:
            self.items.pop(place(addr), None)

    def clear(self):
        """A new password from the command line: nobody waits any more (so the owner is never locked out)."""
        with self.lock:
            self.items.clear()
            self.all.clear()
            self.all_until = 0.0


# ---- sessions ----

def digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def cookie(token, max_age=None, secure=False):
    """The Set-Cookie value. No max_age: the browser forgets it when it closes; 0 deletes it. `secure` (HTTPS):
    the __Host- name and Secure, so it never travels without encryption and no other site name can set it."""
    head = [f"{SECURE_COOKIE}={token}", "Secure"] if secure else [f"{COOKIE}={token}"]
    return "; ".join(head + ["HttpOnly", "SameSite=Strict", "Path=/"] + ([] if max_age is None else [f"Max-Age={int(max_age)}"]))


def cookie_value(header, secure=False):
    """Our session ID from a Cookie header (the __Host- one under HTTPS), or ''. Other programs on the same host may
    set cookies too."""
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == (SECURE_COOKIE if secure else COOKIE):
            return value.strip()
    return ""


def ended(item, now):
    """True when a session is too old: since last use, or in total. Wall-clock times, as stored, so a big jump
    forward ends sessions (the safe side)."""
    idle, most = (KEEP_IDLE, KEEP_MOST) if item["keep"] else (BRIEF_IDLE, BRIEF_MOST)
    return now - item["used"] > idle or now - item["start"] > most


def device_name(agent):
    """A short name for the browser that signs in, from its User-Agent: "Chrome on Android"."""
    agent = (agent or "")[:512]
    found = [next((name for name, marks in table if any(mark in agent for mark in marks)), "") for table in (BROWSERS, SYSTEMS)]
    return f"{found[0] or 'Browser'} on {found[1]}" if found[1] else UNKNOWN_DEVICE


class Sessions:
    """Who is signed in: SHA-256 of each session ID -> {"keep", "start", "used", "sent"} (wall-clock seconds), "role"
    ("owner", or "viewer": family view), plus what Settings > Security shows: "id" (a random public id, never the
    session ID), "device" and "address" at sign-in.
    `path` None: in memory only (the demo). New and ended sessions are written at once; last-used times at most
    every SAVE_EVERY and at stop (flush), so idle polls never write the file."""

    def __init__(self, path):
        self.path, self.lock, self.items = path, threading.Lock(), {}
        self._dirty, self._saved = False, time.monotonic()
        if path:
            self._load()

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            data = None
        items = data.get("sessions") if isinstance(data, dict) else None
        if not isinstance(items, dict):
            log("WARN", f"Sign-ins in {self.path.name} could not be read, so every device signs in again.")
            return
        now = time.time()
        for key, item in items.items():
            if (isinstance(item, dict) and isinstance(item.get("keep"), bool)
                    and all(isinstance(item.get(k), (int, float)) for k in ("start", "used", "sent")) and not ended(item, now)):
                item = dict(item, id=item.get("id") or secrets.token_urlsafe(9))   # sign-ins from before Settings > Security
                for name, empty in (("device", UNKNOWN_DEVICE), ("address", "")):
                    item[name] = str(item.get(name) or empty)[:64]
                if item.get("role") not in ROLES:  # sign-ins from before family view were the owner's
                    item["role"] = "owner"
                self.items[str(key)] = item

    def start(self, keep, device="", address="", role="owner"):
        """A new session; returns its ID (the cookie value), which is never stored."""
        token, now = secrets.token_urlsafe(32), time.time()
        with self.lock:
            self.items[digest(token)] = {"keep": bool(keep), "start": now, "used": now, "sent": now, "role": role,
                                         "id": secrets.token_urlsafe(9), "device": device or UNKNOWN_DEVICE, "address": address}
            for key in sorted(self.items, key=lambda k: self.items[k]["used"])[:-MOST_SESSIONS]:
                del self.items[key]
            self._save()
        return token

    def public(self, token):
        """Every live session for Settings > Security, this one first, then the most recently used: public id,
        device, address, last use, role and whether it is this browser's. Never a session ID or its hash."""
        mine, now = digest(token or ""), time.time()
        with self.lock:
            rows = [{"id": item["id"], "device": item["device"], "address": item["address"], "last": item["used"],
                     "role": item["role"], "current": key == mine} for key, item in self.items.items() if not ended(item, now)]
        return sorted(rows, key=lambda row: (not row["current"], -row["last"]))

    def _drop(self, keys):
        """Holding the lock: end these sessions and write the file when there were any."""
        for key in keys:
            del self.items[key]
        if keys:
            self._save()

    def end_id(self, public_id):
        """Sign out the session with this public id (Settings > Security). Returns its device, or '' when none had it."""
        with self.lock:
            keys = [key for key, item in self.items.items() if item["id"] == public_id]
            device = self.items[keys[0]]["device"] if keys else ""
            self._drop(keys)
        return device

    def end_others(self, token):
        """"Sign out everywhere else": every session but this browser's."""
        mine = digest(token or "")
        with self.lock:
            self._drop([key for key in self.items if key != mine])

    def end_role(self, role):
        """A new family password, or family view turned off: every family (viewer) session ends."""
        with self.lock:
            self._drop([key for key, item in self.items.items() if item["role"] == role])

    def end_before(self, since):
        """A new password from the command line: sessions that started before it end."""
        with self.lock:
            self._drop([key for key, item in self.items.items() if item["start"] < since])

    def restart(self, token):
        """A new password from the page: every session ends, and this browser gets a new one like the one it had
        (kept or not, same device). Returns (its ID, kept)."""
        with self.lock:
            item = self.items.get(digest(token or "")) or {"keep": True, "device": "", "address": "", "role": "owner"}
            self.items.clear()
        return self.start(item["keep"], item["device"], item["address"], item["role"]), item["keep"]

    def check(self, token):
        """The session for this cookie value, or None. A kept session also says when to send its cookie again
        ("renew") and for how long ("max_age")."""
        if not token or len(token) > 100:
            return None
        key, now = digest(token), time.time()
        with self.lock:
            found = next((k for k in self.items if hmac.compare_digest(k, key)), None)
            if found is None:
                return None
            item = self.items[found]
            if ended(item, now):
                del self.items[found]
                self._dirty = True
                return None
            item["used"], self._dirty = now, True
            renew = item["keep"] and now - item["sent"] >= RENEW_AFTER
            if renew:
                item["sent"] = now
            if time.monotonic() - self._saved >= SAVE_EVERY:
                self._save()
            return dict(item, renew=renew, max_age=min(KEEP_IDLE, item["start"] + KEEP_MOST - now))

    def end(self, token):
        """Sign out: this session can never be used again."""
        with self.lock:
            if self.items.pop(digest(token or ""), None):
                self._save()

    def flush(self):
        """Write last-used times not written yet (at stop)."""
        with self.lock:
            if self._dirty:
                self._save()

    def _save(self):
        """Holding the lock: write sessions.json now (without sessions that ended)."""
        now = time.time()
        self.items = {k: v for k, v in self.items.items() if not ended(v, now)}
        if self.path:
            try:
                private_write(self.path, json.dumps({"version": 1, "sessions": self.items}))
            except OSError as problem:
                log("ERROR", f"Couldn't save sign-ins to {self.path} ({problem.strerror}).")
        self._dirty, self._saved = False, time.monotonic()


# ---- the security log ----

def folds_into(entries, event, address, now):
    """The entry a wrong try adds to: the newest of its kind from the same address within FOLD_WITHIN, with only wrong
    tries from there after it (looking back two entries), or None."""
    for entry in reversed(entries[-2:]):
        if entry["event"] not in FOLDED or entry.get("address") != address or now - entry["at"] >= FOLD_WITHIN:
            return None
        if entry["event"] == event:
            return entry
    return None


class SecurityLog:
    """security.json: sign-ins and security changes for Settings > Security > Activity. Each entry has "at"
    (wall-clock seconds), "event", "who" ("owner", "token <name>", "command line", or '' when nobody signed in),
    "address", "device" (see device_name), and when there is one "what" (a token's, channel's or device's name) and
    "count" (wrong tries folded into one line). Nothing secret ever goes in. The newest LOG_MOST, LOG_DAYS at most.
    The file is read again for each entry, so --set-password (another process) adds its own. `path` None: in memory."""

    def __init__(self, path):
        self.path, self.lock, self.memory, self._warned = path, threading.Lock(), [], False

    def _read(self):
        """The entries, oldest first. A missing file is an empty log; a broken one too, with one warning."""
        if not self.path:
            return [dict(entry) for entry in self.memory]
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return []
        except (OSError, ValueError):
            data = None
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            if not self._warned:
                log("WARN", f"The security log {self.path.name} could not be read, so it starts again empty.")
                self._warned = True
            return []
        return [entry for entry in entries if isinstance(entry, dict) and isinstance(entry.get("at"), (int, float))
                and isinstance(entry.get("event"), str)]

    def add(self, event, who="", address="", device="", what=""):
        """One entry. A wrong try from the same address as one of the last two entries, within FOLD_WITHIN, adds
        to that line's count instead (a run of wrong passwords and the waits they start stay two lines)."""
        now, address = time.time(), str(address or "")[:64]
        with self.lock:
            entries = self._read()
            latest = max((entry["at"] for entry in entries[-2:]), default=0)
            if 0 <= latest - now < 1:             # the clock hasn't moved on (some count in 16 ms steps): keep the order,
                now = latest + 0.001              # so "before" pages never skip or repeat an entry
            same = folds_into(entries, event, address, now) if event in FOLDED else None
            if same:
                same.update(at=now, count=same.get("count", 1) + 1)
            else:
                entry = {"at": now, "event": event, "who": who, "address": address, "device": str(device or "")[:64]}
                if what:
                    entry["what"] = str(what)[:64]
                entries.append(entry)
            entries = [entry for entry in entries if now - entry["at"] < LOG_DAYS * DAY][-LOG_MOST:]
            if not self.path:
                self.memory = entries
                return
            try:
                private_write(self.path, json.dumps({"version": 1, "entries": entries}))
            except OSError as problem:
                log("ERROR", f"Couldn't save the security log to {self.path} ({problem.strerror}).")

    def page(self, before=None):
        """LOG_PAGE entries, newest first (by their stored time, so a clock that jumped can't scramble pages), older
        than `before` when given: (entries, whether there are more)."""
        with self.lock:
            entries = sorted(reversed(self._read()), key=lambda entry: entry["at"], reverse=True)
        if before is not None:
            entries = [entry for entry in entries if entry["at"] < before]
        return entries[:LOG_PAGE], len(entries) > LOG_PAGE

    def known(self, device, address):
        """True when this device and address signed in within LOG_DAYS (the log holds no older entries)."""
        with self.lock:
            return any(entry["event"] in ("signin", "setup") and entry.get("device") == device and entry.get("address") == address
                       for entry in self._read())


# ---- access tokens ----

def base62(data):
    """Bytes as letters and digits only (no signs that need care in a header or a shell): 43 of them for 32 bytes."""
    number, text = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 62)
        text = BASE62[digit] + text
    return text.rjust(math.ceil(len(data) * 8 / math.log2(62)), "0")


class Tokens:
    """Access tokens for other programs (Home Assistant, scripts): `cn_` and 32 random bytes in base62, shown once.
    tokens.json keeps, for each, a public id, name, rights ("read" or "change"), when it was made, when it ends
    (0: never), its last use, and the token's SHA-256, never the token. Last use reaches the file at most every
    SAVE_EVERY and at stop (flush). `path` None: in memory only (the demo)."""

    def __init__(self, path):
        self.path, self.lock, self.items = path, threading.Lock(), {}
        self._dirty, self._saved = False, time.monotonic()
        if path:
            self._load()

    def _load(self):
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return
        except (OSError, ValueError):
            data = None
        items = data.get("tokens") if isinstance(data, dict) else None
        if not isinstance(items, list):
            log("WARN", f"Access tokens in {self.path.name} could not be read, so none works. Make new ones in Settings > Connected apps.")
            return
        for item in items:
            if (isinstance(item, dict) and all(isinstance(item.get(k), str) for k in ("id", "name", "hash"))
                    and item.get("rights") in TOKEN_RIGHTS and all(isinstance(item.get(k), (int, float)) for k in ("made", "ends", "used"))):
                self.items[item["id"]] = item

    @staticmethod
    def _public(item):
        return {k: item[k] for k in ("id", "name", "rights", "made", "ends", "used")}

    def public(self):
        """Every token for Settings > Connected apps, the newest first: never the token or its hash."""
        with self.lock:
            return sorted(map(self._public, self.items.values()), key=lambda item: -item["made"])

    def make(self, name, rights, days):
        """A new token: (the token, to show once; its public entry). Refused (400) without a name or past MOST_TOKENS;
        ValueError for rights or days the page never sends."""
        name = " ".join(str(name).split())[:40] if isinstance(name, str) else ""
        if rights not in TOKEN_RIGHTS or type(days) is not int or days not in TOKEN_DAYS:
            raise ValueError
        if not name:
            raise Refused(400, "Give the token a name, like Home Assistant.", "name")
        token, now = "cn_" + base62(secrets.token_bytes(32)), time.time()
        item = {"id": secrets.token_urlsafe(9), "name": name, "rights": rights, "made": now,
                "ends": now + days * DAY if days else 0, "used": 0, "hash": digest(token)}
        with self.lock:
            if len(self.items) >= MOST_TOKENS:
                raise Refused(400, f"{MOST_TOKENS} tokens at most. Remove one first.", "name")
            self.items[item["id"]] = item
            self._save()
        return token, self._public(item)

    def remove(self, public_id):
        """Remove a token: the program that uses it gets 401 from now on. Returns its name; ValueError when gone."""
        with self.lock:
            item = self.items.pop(public_id, None)
            if item is None:
                raise ValueError
            self._save()
        return item["name"]

    def check(self, token):
        """(the public entry of this token or None, whether it is a known token that ended). Last use is noted."""
        if not token.startswith("cn_") or len(token) > 100:
            return None, False
        key, now = digest(token), time.time()
        with self.lock:
            found = None
            for item in self.items.values():      # every one is compared, in constant time
                if hmac.compare_digest(item["hash"], key):
                    found = item
            if found is None:
                return None, False
            if found["ends"] and now >= found["ends"]:
                return None, True
            found["used"], self._dirty = now, True
            if time.monotonic() - self._saved >= SAVE_EVERY:
                self._save()
            return self._public(found), False

    def flush(self):
        with self.lock:
            if self._dirty:
                self._save()

    def _save(self):
        """Holding the lock: write tokens.json now."""
        if self.path:
            try:
                private_write(self.path, json.dumps({"version": 1, "tokens": list(self.items.values())}))
            except OSError as problem:
                log("ERROR", f"Couldn't save access tokens to {self.path} ({problem.strerror}).")
        self._dirty, self._saved = False, time.monotonic()


# ---- alert buttons ----

class ActionCodes:
    """One-time codes for the buttons on a phone alert ("It's mine" in ntfy): 32 random bytes each, made when the
    message is sent, for one device and one action, ACTION_LIFE. Only each code's SHA-256 is kept, with its device,
    action, when it was made and whether it was used. At most MOST_ACTIONS, the oldest dropped. alerts.Alerts keeps
    them in alerts.json (saved()), so a button still works after a restart. Not thread-safe on its own: the caller
    holds its lock (Alerts.calm_lock), which also covers writing the file."""

    def __init__(self, saved=None):
        self.items = {}                           # SHA-256 of a code -> {"key", "action", "made", "used"}
        for item in saved if isinstance(saved, list) else ():
            if (isinstance(item, dict) and isinstance(item.get("hash"), str) and isinstance(item.get("key"), str)
                    and item.get("action") in ACTIONS and isinstance(item.get("made"), (int, float))
                    and isinstance(item.get("used"), bool)):
                self.items[item["hash"]] = {k: item[k] for k in ("key", "action", "made", "used")}

    def make(self, key, action="known", now=None):
        """A new code for `action` on device `key`: the code, to put in the button (never stored)."""
        if action not in ACTIONS:
            raise ValueError(action)
        now = time.time() if now is None else now
        self.prune(now)
        while len(self.items) >= MOST_ACTIONS:
            del self.items[min(self.items, key=lambda h: self.items[h]["made"])]
        code = secrets.token_urlsafe(32)
        self.items[digest(code)] = {"key": key, "action": action, "made": now, "used": False}
        return code

    def use(self, code, now=None):
        """Use a code once: (device key, action). Refused (410): ALREADY_DONE for a used code, TOO_OLD for one older
        than ACTION_LIFE or unknown (a wrong code too; the caller counts that as a wrong try)."""
        now = time.time() if now is None else now
        self.prune(now)
        key = digest(code) if isinstance(code, str) and 0 < len(code) <= 100 else ""
        found = None
        for stored in self.items:                 # every one is compared, in constant time
            if hmac.compare_digest(stored, key):
                found = stored
        if found is None:
            raise Refused(410, TOO_OLD)
        item = self.items[found]
        if item["used"]:
            raise Refused(410, ALREADY_DONE)
        item["used"] = True
        return item["key"], item["action"]

    def prune(self, now):
        """Drop the codes older than ACTION_LIFE. True when one went."""
        old = [h for h, item in self.items.items() if not 0 <= now - item["made"] < ACTION_LIFE]
        for stored in old:
            del self.items[stored]
        return bool(old)

    def clear(self):
        self.items.clear()

    def saved(self):
        """What alerts.json keeps: hashes only."""
        return [dict(item, hash=stored) for stored, item in self.items.items()]


# ---- the owner ----

class Auth:
    """The owner password, the family password, two-step verification, sessions, access tokens and security log for one
    data folder (`folder` None: in memory, for the demo). Raises AuthError when auth.json exists but can't be used."""

    def __init__(self, folder):
        self.path = folder / "auth.json" if folder else None
        self.lock, self.stored, self.since, self.code, self._seen = threading.Lock(), "", 0, None, None
        self.viewer, self.two = "", None          # the family password's hash; two-step: {"secret", "last", "recovery"}
        self.new_two = None                       # a two-step secret shown in Settings, not confirmed yet: (secret, when)
        self.pending = {}                         # SHA-256 of a pending sign-in token -> a right password waiting for its code
        self._looked = time.monotonic()
        self.throttle = Throttle()
        self.sessions = Sessions(folder / "sessions.json" if folder else None)
        self.tokens = Tokens(folder / "tokens.json" if folder else None)
        self.security = SecurityLog(folder / "security.json" if folder else None)
        self._read(strict=True)

    def _read(self, strict=False):
        """Holding the lock (or at start): read auth.json when it changed (--set-password from another process).
        A missing file keeps the password from before (none at a first start); a broken one stops the start
        (strict) or is skipped with a warning. A broken family password or two-step part counts as broken: two-step
        never turns itself off."""
        if not self.path:
            return
        try:
            stat = self.path.stat()
            if (stat.st_mtime_ns, stat.st_size) == self._seen:
                return
            data = read_auth(self.path)
            stored, since, viewer, two = data["password"], float(data.get("since") or 0), data.get("viewer") or "", data.get("two_step")
            parse(stored)
            if viewer:
                parse(viewer)
            if two is not None and not two_step_ok(two):
                raise ValueError("two_step")
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            if strict:
                raise AuthError(f"Can't read the password file {self.path}. "
                                "Run claritynet --set-password to set the password again.") from None
            log("WARN", f"Can't read {self.path}; the password from before is still used.")
            return
        if self.stored and stored != self.stored:  # --set-password: the owner gets in at once, whatever the waits
            self.throttle.clear()
        if since > self.since:                     # and every device signs in again
            self.sessions.end_before(since)
        self.stored, self.since, self.viewer, self.two = stored, since, viewer, two
        self._seen = (stat.st_mtime_ns, stat.st_size)

    def reload_if_changed(self):
        """Look at auth.json again (at most every RELOAD_EVERY seconds), so a password set on the command line
        ends the sessions of a server that runs, even while nobody signs in."""
        now = time.monotonic()
        if now - self._looked >= RELOAD_EVERY:
            self._looked = now
            with self.lock:
                self._read()

    def check(self, token):
        """The session for this cookie value (see Sessions.check), or None."""
        self.reload_if_changed()
        return self.sessions.check(token)

    def needed(self):
        """True while no password is set: the setup page shows."""
        with self.lock:
            self._read()
            return not self.stored

    def status(self):
        """What Settings > Security shows about family view and two-step verification (never a hash or the secret)."""
        with self.lock:
            self._read()
            return {"family": bool(self.viewer), "two_step": {"on": bool(self.two), "left": len(self.two["recovery"]) if self.two else 0}}

    def new_code(self):
        """Start setup: a new setup code (printed in the log by cli.main)."""
        self.code = SetupCode()
        return str(self.code)

    def set(self, password):
        """Set the password (setup, --password-file). Refused (400) with the reason."""
        with self.lock:
            self._keep(write_password(self.path, password, self.since, family=self.viewer))

    def _keep(self, stored):
        """Holding the lock: use this hash from now on (already in auth.json)."""
        self.stored = stored
        self._seen_now()

    def _change(self, **fields):
        """Holding the lock: change these fields of auth.json ("viewer", "two_step"; None turns one off) and use them
        from now on."""
        write_auth(self.path, **fields)
        if "viewer" in fields:
            self.viewer = fields["viewer"] or ""
        if "two_step" in fields:
            self.two = fields["two_step"]
        self._seen_now()

    def _seen_now(self):
        """Holding the lock: auth.json as it is now is what this process wrote (no need to read it again)."""
        if self.path:
            stat = self.path.stat()
            self._seen = (stat.st_mtime_ns, stat.st_size)

    def setup(self, password, code, addr, local, device=""):
        """The setup page: the code (not from the server itself), then the password. Returns a kept session's ID.
        `addr`: where the request comes from (for the throttle); `device`: see device_name. The lock makes a second
        browser finishing at the same time fail with "Already set up"."""
        with self.lock:
            self._read()
            if self.stored:
                raise Refused(409, "Already set up. Sign in.")
            if not local:
                self.throttle.gate(addr, "code")
                if self.code and self.code.expired():
                    raise Refused(400, "That setup code has expired. Restart ClarityNet for a new one.", "code")
                if not (self.code and self.code.matches(code)):
                    self.failed(addr, device, "code")
                    raise Refused(400, "That setup code is not right.", "code")
                self.throttle.passed(addr)
            self._keep(write_password(self.path, password, self.since))
            self.code = None
        log("INFO", "Owner password set. Setup is closed.")
        self.security.add("setup", "owner", addr, device)
        return self.sessions.start(True, device, addr)

    def failed(self, addr, device, event):
        """A wrong password, code or token: a wrong try for the throttle, and a line in the security log (and one
        more when it starts a wait)."""
        wait = self.throttle.failed(addr)
        self.security.add(event, "", addr, device)
        if wait:
            self.security.add("lockout", "", addr, device)

    def _verify(self, password, addr, field, device="", family=False):
        """The password against the owner's hash (and with `family` then the family one), behind the throttle:
        (role "owner" or "viewer", or None when wrong; redo; the hash it matched), or Refused (429) while `addr` must
        wait after wrong tries; no hash is made then. A wrong password counts as one wrong try."""
        with self.lock:
            self._read()
            stored, viewer = self.stored, self.viewer if family else ""
        if not stored:
            raise Refused(400, "Set up first.")
        gate = functools.partial(self.throttle.gate, addr, field)
        gate()                                    # checked again once a hashing slot is free
        role, (right, redo) = "owner", verify(password, stored, gate)
        if not right and viewer:                  # the owner first: the two can never be the same (SAME_AS_*)
            role, stored, (right, redo) = "viewer", viewer, verify(password, viewer, gate)
        if right:
            self.throttle.passed(addr)
        else:
            self.failed(addr, device, "failed")
        return role if right else None, redo, stored

    def login(self, password, keep, addr, device=""):
        """The sign-in page: ("owner" or "viewer", a new session's ID) for the right password; ("code", a pending
        token) when the owner has two-step verification on (login_code then takes the code); else Refused (401), or (429)
        while `addr` must wait. A hash made with old values is made again now."""
        role, redo, stored = self._verify(password, addr, "password", device, family=True)
        if not role:
            raise Refused(401, WRONG, "password")
        if redo:
            fresh = hash_password(password)
            with self.lock:
                if role == "owner" and self.stored == stored:
                    self._keep(save_hash(self.path, fresh, self.since))
                elif role == "viewer" and self.viewer == stored:
                    self._change(viewer=fresh)
        if role == "owner" and self.two:
            return "code", self._pend(keep, device, addr)
        self.security.add("signin", "owner" if role == "owner" else "family", addr, device)
        return role, self.sessions.start(keep, device, addr, role)

    def _pend(self, keep, device, addr):
        """A right owner password that waits for its code: a token for the page to send with the code (never stored)."""
        token, now = secrets.token_urlsafe(32), time.monotonic()
        with self.lock:
            self.pending = {key: item for key, item in self.pending.items() if now - item["made"] < PENDING_LIFE}
            while len(self.pending) >= MOST_PENDING:
                del self.pending[next(iter(self.pending))]    # the oldest
            self.pending[digest(token)] = {"keep": keep, "device": device, "place": place(addr), "made": now, "tries": 0}
        return token

    def login_code(self, pending, code, recovery, addr, device=""):
        """The second step of signing in: the pending token from login and a code from the app, or a recovery code
        (used once). Returns (a new owner session's ID, kept). Refused (401) for a wrong code (field "code" or
        "recovery"), or with field "pending" when the password must be typed again (5 minutes passed, 5 wrong codes,
        or two-step was turned off meanwhile); (429) while `addr` must wait. Wrong codes count as wrong tries."""
        field = "recovery" if recovery else "code"
        self.throttle.gate(addr, field)
        given = ""
        if recovery:                              # hashed outside the lock (it takes a moment)
            with self.lock:
                self._read()
                kept = list(self.two["recovery"]) if self.two else []
            given = recovery_hash(recovery, kept)
        key, now = digest(pending or ""), time.monotonic()
        with self.lock:
            self._read()
            found = next((k for k in self.pending if hmac.compare_digest(k, key)), None)
            item = self.pending.get(found)
            if not item or now - item["made"] >= PENDING_LIFE or item["place"] != place(addr) or not self.two:
                self.pending.pop(found, None)
                raise Refused(401, "Sign in again. That took too long.", "pending")
            if recovery:
                left = [kept for kept in self.two["recovery"] if not hmac.compare_digest(kept.rpartition("$")[2], given)]
                right = len(left) < len(self.two["recovery"])
                change = dict(self.two, recovery=left)
            else:
                step = check_totp(base64.b32decode(self.two["secret"]), code, time.time(), self.two["last"])
                right = step is not None
                change = dict(self.two, last=step)
            if right:
                del self.pending[found]
                self._change(two_step=change)
            else:
                item["tries"] += 1
                if item["tries"] >= PENDING_TRIES:
                    del self.pending[found]
        if not right:
            self.failed(addr, device, "code_failed")
            raise Refused(401, WRONG_CODE, field)
        self.throttle.passed(addr)
        if recovery:
            self.security.add("recovery_used", "owner", addr, device)
        self.security.add("signin", "owner", addr, device)
        return self.sessions.start(item["keep"], device, addr), item["keep"]

    def two_step_begin(self):
        """Settings > Security > Two-step verification > Turn on: a new secret for the app (in memory until a code
        confirms it). Refused (409) when it is on already."""
        with self.lock:
            self._read()
            if self.two:
                raise Refused(409, "Two-step verification is on already.")
            self.new_two = (new_secret(), time.monotonic())
            return self.new_two[0]

    def two_step_confirm(self, code, addr, device=""):
        """The first code from the app turns two-step on. Returns the recovery codes, shown this one time (only
        their hashes are kept). A wrong code is Refused (400) and counts as a wrong try."""
        late = Refused(400, "That took too long. Press Cancel and start again.", "code")
        self.throttle.gate(addr, "code")
        with self.lock:
            secret, made = self.new_two or ("", 0.0)
            if not secret or time.monotonic() - made > TWO_STEP_SETUP:
                self.new_two = None
                raise late
        step = check_totp(base64.b32decode(secret), code, time.time())
        if step is None:
            self.failed(addr, device, "code_failed")
            raise Refused(400, WRONG_CODE, "code")
        codes = new_recovery_codes()
        keys = recovery_keys(codes)               # hashed outside the lock (it takes a moment)
        with self.lock:
            if not self.new_two or self.new_two[0] != secret:     # cancelled or begun again meanwhile
                raise late
            self._change(two_step={"secret": secret, "last": step, "recovery": keys})
            self.new_two = None
        self.throttle.passed(addr)
        log("INFO", "Two-step verification turned on.")
        self.security.add("two_step_on", "owner", addr, device)
        return codes

    def confirm(self, password, addr, device="", field="current", wrong="Your password is not right."):
        """The owner password again before a change that touches how anyone gets in (ASVS 7.5.1): a wrong one counts
        like a wrong sign-in and is Refused (400, so the page stays signed in) about `field`; (429) while `addr` waits."""
        if not self._verify(password, addr, field, device)[0]:
            raise Refused(400, wrong, field)

    def two_step_off(self, password, addr, device=""):
        """Turn two-step off: the owner password first."""
        self.confirm(password, addr, device, "password")
        with self.lock:
            self._change(two_step=None)
            self.new_two = None
            self.pending.clear()
        log("INFO", "Two-step verification turned off.")
        self.security.add("two_step_off", "owner", addr, device)

    def set_viewer(self, password, addr, device=""):
        """Family view: a family (viewer) password, or None to turn it off. Refused (400) when it breaks the rules or
        is the owner's. Every family session ends either way, so a new password or "off" takes effect at once."""
        if password is None:
            with self.lock:
                self._change(viewer=None)
            event = "viewer_off"
        else:
            reason = check_rules(password)
            if reason:
                raise Refused(400, reason, "password")
            with self.lock:
                self._read()
                stored = self.stored
            if verify(password, stored)[0]:
                raise Refused(400, SAME_AS_OWNER, "password")
            fresh = hash_password(password)
            with self.lock:
                event = "viewer_changed" if self.viewer else "viewer_on"
                self._change(viewer=fresh)
        self.sessions.end_role("viewer")
        log("INFO", {"viewer_on": "Family view turned on.", "viewer_changed": "Family password changed. Family devices are signed out.",
                     "viewer_off": "Family view turned off. Family devices are signed out."}[event])
        self.security.add(event, "owner", addr, device)

    def change(self, current, new, token, addr, device=""):
        """Settings > Security: the current password (a wrong one counts like a wrong sign-in, 400 so the page
        stays signed in), then the new one. Every other device is signed out; this browser gets a new session.
        Returns (its ID, kept)."""
        reason = check_rules(new)                 # before any hash: a refused new password costs nothing
        if reason:
            raise Refused(400, reason, "new")
        self.confirm(current, addr, device, wrong="Your current password is not right.")
        with self.lock:
            self._keep(write_password(self.path, new, self.since, "new", self.viewer))
        log("INFO", "Password changed in Settings. Every other device is signed out.")
        self.security.add("password", "owner", addr, device)
        return self.sessions.restart(token)

    def token(self, token, addr, device=""):
        """The entry of a valid access token (Authorization: Bearer), or None. An unknown or removed token counts
        as a wrong try (a token that ended doesn't: that is a program nobody updated, not a guess). Refused (429)
        while `addr` must wait. A right token never clears the waits, so it can't help guess the password."""
        self.throttle.gate(addr, "token")
        found, ended = self.tokens.check(token)
        if found is None and not ended:
            self.failed(addr, device, "token_failed")
        return found
