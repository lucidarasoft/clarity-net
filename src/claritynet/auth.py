# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Server mode's sign-in: the owner password (hash, rules, auth.json), the one-time setup code, waits after wrong
tries (Throttle), and sessions (sessions.json). Both files are in the data folder and only this user may read them. Neither a password nor a
session ID is ever stored: only a hash of it."""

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
import threading
import time
import unicodedata

from .log import log

SCRYPT = (2 ** 17, 8, 1)                          # N, r, p: about 128 MB and a fraction of a second per hash
PBKDF2_ROUNDS = 600_000                           # where Python has no scrypt (an old OpenSSL)
HASHING = threading.BoundedSemaphore(2)           # at most 2 hashes at once: each scrypt needs 128 MB
SHORTEST, LONGEST = 15, 128                       # password length, in characters (code points, after NFKC)
COMMON = frozenset((                              # long passwords that are still among the first ones guessed
    "passwordpassword", "password1234567", "password12345678", "password123456789", "passw0rdpassw0rd",
    "123456789012345", "1234567890123456", "12345678901234567890", "098765432109876", "0987654321098765",
    "qwertyuiopasdfg", "qwertyuiopasdfgh", "qwertyuiopasdfghjkl", "qwertyuiopasdfghjklzxcvbnm", "qwertyqwertyqwerty",
    "1q2w3e4r5t6y7u8i", "1q2w3e4r5t6y7u8i9o0p", "1qaz2wsx3edc4rfv", "zaq12wsxcde34rfv", "qazwsxedcrfvtgb",
    "abcdefghijklmno", "abcdefghijklmnop", "abcdefghijklmnopqrstuvwxyz", "asdfghjklasdfghjkl", "iloveyouiloveyou",
    "letmeinletmeinletmein", "welcomewelcomewelcome", "changemechangeme", "administrator123", "correcthorsebatterystaple",
    "mypasswordismypassword", "thisismypassword", "thequickbrownfoxjumpsoverthelazydog",
))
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
COOKIE = "claritynet_sid"
WRONG = "That password is not right."
TOO_MANY = "Too many tries."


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
    so a stop half-way never leaves half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.unlink(missing_ok=True)                  # made again, so the mode below applies
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as file:
        file.write(text)
    os.replace(temp, path)


# ---- the password ----

def normal(password):
    """The password as it is checked and hashed: NFKC, so the same text typed on another keyboard matches."""
    return unicodedata.normalize("NFKC", password)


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
    if low in COMMON or low.replace(" ", "") in COMMON:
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


def write_password(path, password):
    """Check the rules, hash and save. Refused (400) with the reason. Returns the stored hash."""
    reason = check_rules(password)
    if reason:
        raise Refused(400, reason, "password")
    return save_hash(path, hash_password(password))


def save_hash(path, stored):
    """Write auth.json (path None: nothing to write). Returns `stored`."""
    if path:
        private_write(path, json.dumps({"version": 1, "password": stored}))
    return stored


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
        """One wrong try. Past the free ones it starts a wait, and each wait is one log line."""
        now, key = time.monotonic(), place(addr)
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


def cookie(token, max_age=None):
    """The Set-Cookie value. No max_age: the browser forgets it when it closes; 0 deletes it."""
    return "; ".join([f"{COOKIE}={token}", "HttpOnly", "SameSite=Strict", "Path=/"] + ([] if max_age is None else [f"Max-Age={int(max_age)}"]))


def cookie_value(header):
    """Our session ID from a Cookie header, or ''. Other programs on the same host may set cookies too."""
    for part in (header or "").split(";"):
        name, _, value = part.strip().partition("=")
        if name == COOKIE:
            return value.strip()
    return ""


def ended(item, now):
    """True when a session is too old: since last use, or in total. Wall-clock times, as stored, so a big jump
    forward ends sessions (the safe side)."""
    idle, most = (KEEP_IDLE, KEEP_MOST) if item["keep"] else (BRIEF_IDLE, BRIEF_MOST)
    return now - item["used"] > idle or now - item["start"] > most


class Sessions:
    """Who is signed in: SHA-256 of each session ID -> {"keep", "start", "used", "sent"} (wall-clock seconds).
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
                self.items[str(key)] = item

    def start(self, keep):
        """A new session; returns its ID (the cookie value), which is never stored."""
        token, now = secrets.token_urlsafe(32), time.time()
        with self.lock:
            self.items[digest(token)] = {"keep": bool(keep), "start": now, "used": now, "sent": now}
            for key in sorted(self.items, key=lambda k: self.items[k]["used"])[:-MOST_SESSIONS]:
                del self.items[key]
            self._save()
        return token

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


# ---- the owner ----

class Auth:
    """The owner password and sessions for one data folder (`folder` None: in memory, for the demo).
    Raises AuthError when auth.json exists but can't be used."""

    def __init__(self, folder):
        self.path = folder / "auth.json" if folder else None
        self.lock, self.stored, self.code, self._seen = threading.Lock(), "", None, None
        self.throttle = Throttle()
        self.sessions = Sessions(folder / "sessions.json" if folder else None)
        self._read(strict=True)

    def _read(self, strict=False):
        """Holding the lock (or at start): read auth.json when it changed (--set-password from another process).
        A missing file keeps the password from before (none at a first start); a broken one stops the start
        (strict) or is skipped with a warning."""
        if not self.path:
            return
        try:
            stat = self.path.stat()
            if (stat.st_mtime_ns, stat.st_size) == self._seen:
                return
            stored = json.loads(self.path.read_text(encoding="utf-8"))["password"]
            parse(stored)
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
        self.stored, self._seen = stored, (stat.st_mtime_ns, stat.st_size)

    def needed(self):
        """True while no password is set: the setup page shows."""
        with self.lock:
            self._read()
            return not self.stored

    def new_code(self):
        """Start setup: a new setup code (printed in the log by cli.main)."""
        self.code = SetupCode()
        return str(self.code)

    def set(self, password):
        """Set the password (setup, --password-file). Refused (400) with the reason."""
        with self.lock:
            self._keep(write_password(self.path, password))

    def _keep(self, stored):
        """Holding the lock: use this hash from now on (already in auth.json)."""
        self.stored = stored
        if self.path:
            stat = self.path.stat()
            self._seen = (stat.st_mtime_ns, stat.st_size)

    def setup(self, password, code, addr, local):
        """The setup page: the code (not from the server itself), then the password. Returns a kept session's ID.
        `addr`: where the request comes from (for the throttle). The lock makes a second browser finishing at the
        same time fail with "Already set up"."""
        with self.lock:
            self._read()
            if self.stored:
                raise Refused(409, "Already set up. Sign in.")
            if not local:
                self.throttle.gate(addr, "code")
                if self.code and self.code.expired():
                    raise Refused(400, "That setup code has expired. Restart ClarityNet for a new one.", "code")
                if not (self.code and self.code.matches(code)):
                    self.throttle.failed(addr)
                    raise Refused(400, "That setup code is not right.", "code")
                self.throttle.passed(addr)
            self._keep(write_password(self.path, password))
            self.code = None
        log("INFO", "Owner password set. Setup is closed.")
        return self.sessions.start(keep=True)

    def login(self, password, keep, addr):
        """The sign-in page: a new session's ID for the right password, else Refused (401), or (429) while `addr`
        must wait after wrong tries; no hash is made then. A hash made with old values is made again now."""
        with self.lock:
            self._read()
            stored = self.stored
        if not stored:
            raise Refused(400, "Set up first.")
        gate = functools.partial(self.throttle.gate, addr, "password")
        gate()                                    # checked again once a hashing slot is free
        right, redo = verify(password, stored, gate)
        if not right:
            self.throttle.failed(addr)
            raise Refused(401, WRONG, "password")
        self.throttle.passed(addr)
        if redo:
            with self.lock:
                if self.stored == stored:
                    self._keep(save_hash(self.path, hash_password(password)))
        return self.sessions.start(keep)
