# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""auth.py: password rules and hashes, auth.json, the setup code, sessions (limits, writes, restarts), the security
log, access tokens and the one-time codes on alert buttons."""

import base64
import contextlib
import io
import json
import os
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import support
from claritynet import auth
from claritynet.auth import Auth, AuthError, Refused, Sessions, Throttle

GOOD = "plum-vivid-otter-canal"
HOME = "192.168.1.20"                             # where the sign-in requests come from
FAST = (2 ** 10, 8, 1)                            # scrypt values small enough for many tests; one test uses the real ones


def folder_for(test):
    path = support.SANDBOX / f"auth-{test.id()}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def fast(test):
    for name in ("SCRYPT", "RECOVERY_SCRYPT"):
        patcher = mock.patch.object(auth, name, FAST)
        patcher.start()
        test.addCleanup(patcher.stop)


class Clock:
    """Fake wall clock and monotonic clock, moved by hand."""

    def __init__(self, test, start=1_800_000_000.0):
        self.now, self.mono = start, 1000.0
        for name, value in (("time", lambda: self.now), ("monotonic", lambda: self.mono)):
            patcher = mock.patch.object(auth.time, name, side_effect=value)
            patcher.start()
            test.addCleanup(patcher.stop)

    def move(self, seconds):
        self.now += seconds
        self.mono += seconds


class Rules(unittest.TestCase):
    def test_rules_table(self):
        for password, refused in (("a" * 14 + "b", None), ("abcdefghijklmn", "at least 15"), ("x" * 127 + "y", None),
                                  ("xy" * 64 + "z", "at most 128"), ("aaaaaaaaaaaaaaaaaaaa", "repeat"),
                                  ("my ClarityNet box 2026", "ClarityNet"), ("PasswordPassword", "repeat the same part"), ("Password1234567", "too common"),
                                  ("correct horse battery staple", "too common"), ("1234567890123456", "too common"),
                                  ("abc abc abc abc abc", "repeat the same part"), ("kettlekettlekettle", "repeat the same part"),
                                  ("ABCDEFGHIJKLMNOPQ", "too common"), ("zyxwvutsrqponml", "too common"), ("9876543210987654", "too common"),
                                  ("qwertyuiopasdfghj", "too common"), ("1qaz2wsx3edc4rfv5tgb", "too common"), ("azertyuiopqsdfg", "too common"),
                                  ("kettle meadow lantern", None), ("abcdefghijklmnox", None),
                                  ("ünïcödé wörds ok", None), ("🐱🐶🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸🐵", None),
                                  ("🐱🐶🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸", "at least 15")):
            reason = auth.check_rules(password)
            if refused is None:
                self.assertIsNone(reason, password)
            else:
                self.assertIn(refused, reason or "", password)

    def test_common_list_from_seclists(self):
        for password in ("mailcreated5240", "PasswordStandard", "QWERTY123456789", "ｍａｉｌｃｒｅａｔｅｄ５２４０"):
            self.assertIn("too common", auth.check_rules(password) or "", password)
        self.assertIsNone(auth.check_rules("mailcreated5241"))
        text = (Path(auth.__file__).parent / "web" / "common-passwords.txt").read_text("utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", text)                      # credited in NOTICE
        entries = [line for line in text.splitlines() if not line.startswith("#")]
        self.assertGreater(len(entries), 50)
        for entry in entries:
            self.assertGreaterEqual(len(entry), auth.SHORTEST, entry)            # shorter ones are refused by length
            self.assertEqual(entry, auth.normal(entry).casefold(), entry)

    def test_each_code_point_counts_once_after_nfkc(self):
        self.assertIsNone(auth.check_rules("ｆｕｌｌｗｉｄｔｈ ｗｏｒｄｓ"))          # 15 characters, wide letters become plain
        self.assertEqual(auth.normal("ｆｕｌｌ"), "full")


class Hashes(unittest.TestCase):
    def test_real_values_and_format(self):
        stored = auth.hash_password(GOOD)
        kind, params, salt, done = stored.split("$")
        self.assertEqual((kind, params), ("scrypt", "131072,8,1"))
        self.assertEqual((len(base64.b64decode(salt)), len(base64.b64decode(done))), (16, 32))
        self.assertNotIn(GOOD, stored)
        self.assertEqual(auth.verify(GOOD, stored), (True, False))
        self.assertEqual(auth.verify(GOOD + "x", stored), (False, False))

    def test_salt_differs_and_nfkc_matches(self):
        fast(self)
        first, second = auth.hash_password("café crème brûlée"), auth.hash_password("café crème brûlée")
        self.assertNotEqual(first, second)
        decomposed = "café crème brûlée"            # the same text, typed another way
        self.assertEqual(auth.verify(decomposed, first), (True, False))

    def test_pbkdf2_where_scrypt_is_missing_and_redone_later(self):
        with mock.patch.object(auth, "best", return_value=("pbkdf2-sha256", (1000,))):
            old = auth.hash_password(GOOD)
            self.assertTrue(old.startswith("pbkdf2-sha256$1000$"))
            self.assertEqual(auth.verify(GOOD, old), (True, False))
        fast(self)
        self.assertEqual(auth.verify(GOOD, old), (True, True))                   # made with other values: redo it
        self.assertEqual(auth.verify("wrong" + GOOD, old), (False, False))

    def test_at_most_two_hashes_at_once(self):
        busy, most, lock = [0], [0], threading.Lock()

        def slow(*args, **kwargs):
            with lock:
                busy[0] += 1
                most[0] = max(most[0], busy[0])
            time.sleep(0.05)
            with lock:
                busy[0] -= 1
            return b"\0" * 32
        with mock.patch.object(auth.hashlib, "scrypt", side_effect=slow):
            threads = [threading.Thread(target=auth.hash_password, args=(GOOD,)) for _ in range(5)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(5)
        self.assertEqual(most[0], 2)


class AuthFile(unittest.TestCase):
    def setUp(self):
        fast(self)
        self.folder = folder_for(self)

    def test_file_holds_only_the_hash(self):
        owner = Auth(self.folder)
        self.assertTrue(owner.needed())
        owner.set(GOOD)
        data = json.loads((self.folder / "auth.json").read_text(encoding="utf-8"))
        self.assertRegex(data["password"], r"^scrypt\$1024,8,1\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+$")
        self.assertNotIn(GOOD, (self.folder / "auth.json").read_text(encoding="utf-8"))
        if os.name == "posix":
            self.assertEqual((self.folder / "auth.json").stat().st_mode & 0o777, 0o600)
        self.assertFalse(Auth(self.folder).needed())                             # read again at the next start

    def test_refused_password_is_not_saved(self):
        with self.assertRaises(Refused) as refused:
            Auth(self.folder).set("short")
        self.assertEqual((refused.exception.status, refused.exception.field), (400, "password"))
        self.assertFalse((self.folder / "auth.json").exists())

    def test_broken_file_stops_the_start(self):
        for text in ("not json", '{"password": "md5$abc"}', '{"other": 1}', "[1]"):
            (self.folder / "auth.json").write_text(text, encoding="utf-8")
            with self.assertRaisesRegex(AuthError, "--set-password"):
                Auth(self.folder)

    def test_a_password_set_by_another_process_is_used_at_the_next_sign_in(self):
        owner = Auth(self.folder)
        owner.set(GOOD)
        time.sleep(0.01)
        auth.write_password(self.folder / "auth.json", "a brand new pass phrase")        # claritynet --set-password
        with self.assertRaises(Refused):
            owner.login(GOOD, True, HOME)
        self.assertTrue(owner.login("a brand new pass phrase", True, HOME))

    def test_a_deleted_file_keeps_the_password(self):
        owner = Auth(self.folder)
        owner.set(GOOD)
        (self.folder / "auth.json").unlink()
        self.assertFalse(owner.needed())                                         # never reopens setup by itself

    def test_old_hash_is_redone_at_sign_in(self):
        with mock.patch.object(auth, "best", return_value=("pbkdf2-sha256", (1000,))):
            auth.write_password(self.folder / "auth.json", GOOD)
        owner = Auth(self.folder)
        owner.login(GOOD, True, HOME)
        self.assertIn('"scrypt$1024,8,1$', (self.folder / "auth.json").read_text(encoding="utf-8"))


class Setup(unittest.TestCase):
    def setUp(self):
        fast(self)
        self.clock = Clock(self)
        self.owner = Auth(None)
        quiet = mock.patch.object(auth, "log")                                   # "Owner password set." (checked in test_server)
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_code_shape(self):
        code = self.owner.new_code()
        self.assertRegex(code, r"^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$")
        self.assertEqual(len(auth.CODE_LETTERS), 32)                            # 8 letters: 40 bits

    def test_from_the_server_itself_no_code(self):
        self.owner.new_code()
        token = self.owner.setup(GOOD, "", HOME, local=True)
        self.assertEqual(len(token), 43)
        self.assertFalse(self.owner.needed())
        self.assertIsNotNone(self.owner.sessions.check(token))
        with self.assertRaises(Refused) as again:                                # a second browser, just after
            self.owner.setup(GOOD, "", HOME, local=True)
        self.assertEqual((again.exception.status, str(again.exception)), (409, "Already set up. Sign in."))

    def test_remote_needs_the_code_and_it_works_once(self):
        code = self.owner.new_code()
        with self.assertRaises(Refused) as wrong:
            self.owner.setup(GOOD, "AAAA-AAAA", HOME, local=False)
        self.assertEqual((wrong.exception.status, str(wrong.exception), wrong.exception.field), (400, "That setup code is not right.", "code"))
        with self.assertRaises(Refused) as weak:                                 # right code, refused password: the code stays usable
            self.owner.setup("short", code.lower().replace("-", " "), HOME, local=False)
        self.assertEqual(weak.exception.field, "password")
        self.owner.setup(GOOD, code.lower(), HOME, local=False)
        with self.assertRaises(Refused):
            self.owner.setup(GOOD, code, HOME, local=False)

    def test_wrong_codes_wait_like_wrong_passwords(self):
        code = self.owner.new_code()
        for _ in range(5):
            with self.assertRaises(Refused) as wrong:
                self.owner.setup(GOOD, "ZZZZ-ZZZZ", HOME, local=False)
            self.assertEqual(wrong.exception.status, 400)
        with self.assertRaises(Refused) as blocked:
            self.owner.setup(GOOD, code, HOME, local=False)                     # even the right code waits
        self.assertEqual((blocked.exception.status, blocked.exception.wait, blocked.exception.field), (429, 30, "code"))
        self.owner.setup(GOOD, code, "192.168.1.30", local=False)               # another device is not held up

    def test_code_ends_after_an_hour(self):
        code = self.owner.new_code()
        self.clock.move(3601)
        with self.assertRaisesRegex(Refused, "expired"):
            self.owner.setup(GOOD, code, HOME, local=False)

    def test_no_code_made_means_no_remote_setup(self):
        with self.assertRaises(Refused):
            self.owner.setup(GOOD, "", HOME, local=False)

    def test_sign_in(self):
        self.owner.set(GOOD)
        with self.assertRaises(Refused) as wrong:
            self.owner.login("not the password at all", True, HOME)
        self.assertEqual((wrong.exception.status, str(wrong.exception)), (401, "That password is not right."))
        first, second = self.owner.login(GOOD, True, HOME), self.owner.login(GOOD, True, HOME)
        self.assertEqual((first[0], second[0]), ("owner", "owner"))
        self.assertNotEqual(first, second)                                       # a new ID every time
        with self.assertRaisesRegex(Refused, "Set up first"):
            Auth(None).login(GOOD, True, HOME)


class Waits(unittest.TestCase):
    """Throttle: 5 free wrong tries per address in 15 minutes, then waits that double; 100 in an hour from all: everyone waits."""

    def setUp(self):
        fast(self)
        self.clock = Clock(self)
        self.throttle = Throttle()
        quiet = mock.patch.object(auth, "log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def fail(self, addr=HOME, times=1):
        for _ in range(times):
            self.assertEqual(self.throttle.check(addr), 0)
            self.throttle.failed(addr)

    def test_waits_double_up_to_15_minutes(self):
        self.fail(times=4)
        self.assertEqual(self.throttle.check(HOME), 0)
        auth.log.assert_not_called()
        self.fail()                                                              # the 5th: a normal answer, then a wait
        waits = []
        for _ in range(7):
            waits.append(self.throttle.check(HOME))
            self.clock.move(waits[-1] - 1)
            self.assertEqual(self.throttle.check(HOME), 1)                       # rounded up, never 0 too soon
            self.clock.move(1)
            self.fail()
        self.assertEqual(waits, [30, 60, 120, 240, 480, 900, 900])
        self.assertEqual(auth.log.call_count, 8)                                 # one line per wait
        self.assertEqual(auth.log.call_args_list[0], mock.call("WARN", f"Too many wrong tries from {HOME}: it must wait 30 s before the next one."))

    def test_quiet_for_15_minutes_or_the_right_password_starts_fresh(self):
        self.fail(times=5)
        self.clock.move(929)
        self.assertEqual(self.throttle.check(HOME), 0)
        self.throttle.failed(HOME)
        self.assertEqual(self.throttle.check(HOME), 60)                          # not yet 15 quiet minutes after the wait
        self.clock.move(60 + 900)
        self.fail(times=4)                                                       # forgiven: free tries again
        self.throttle.passed(HOME)
        self.fail(times=4)
        self.assertEqual(self.throttle.check(HOME), 0)

    def test_other_addresses_and_ipv6_neighbours(self):
        self.fail(times=5)
        self.assertEqual(self.throttle.check("192.168.1.21"), 0)
        self.fail("2001:db8:1:2::10", times=5)
        self.assertEqual(self.throttle.check("2001:db8:1:2:aaaa::99"), 30)       # the same /64: the same home
        self.assertEqual(self.throttle.check("2001:db8:1:3::10"), 0)
        self.assertEqual(self.throttle.check("::ffff:192.168.1.20"), 30)

    def test_100_wrong_tries_in_an_hour_from_anywhere_make_everyone_wait(self):
        for n in range(99):
            self.fail(f"10.0.{n // 250}.{n % 250}")
            self.clock.move(10)
        self.assertEqual(self.throttle.check("192.168.9.9"), 0)
        self.fail("10.9.9.9")
        self.assertEqual(self.throttle.check("192.168.9.9"), 900)
        warns = [c for c in auth.log.call_args_list if "everyone" in c.args[1]]
        self.assertEqual(warns, [mock.call("WARN", "100 wrong tries in the last hour from all addresses: everyone must wait 900 s.")])

    def test_remembers_at_most_1000_addresses(self):
        for n in range(2000):
            self.throttle.failed(f"10.{n // 65536}.{n // 256 % 256}.{n % 256}")
            self.clock.move(60)                                                  # slow enough for the hourly rule
        self.assertEqual(len(self.throttle.items), 1000)
        self.assertIn("10.0.7.207", self.throttle.items)                         # the newest stay

    def test_no_hash_while_waiting_and_the_right_password_clears(self):
        owner = Auth(None)
        owner.set(GOOD)
        for _ in range(5):
            with self.assertRaises(Refused):
                owner.login("not the password at all", True, HOME)
        with mock.patch.object(auth.hashlib, "scrypt", wraps=auth.hashlib.scrypt) as hashes:
            with self.assertRaises(Refused) as waiting:
                owner.login(GOOD, True, HOME)
            self.assertEqual((waiting.exception.status, str(waiting.exception), waiting.exception.wait), (429, "Too many tries.", 30))
            hashes.assert_not_called()
            self.assertTrue(owner.login(GOOD, True, "192.168.1.21"))           # another device signs in
            self.clock.move(30)
            self.assertTrue(owner.login(GOOD, True, HOME))
        self.assertNotIn(HOME, owner.throttle.items)

    def test_a_new_password_from_the_command_line_ends_every_wait(self):
        folder = folder_for(self)
        owner = Auth(folder)
        owner.set(GOOD)
        for _ in range(5):
            with self.assertRaises(Refused):
                owner.login("not the password at all", True, HOME)
        auth.write_password(folder / "auth.json", "a brand new pass phrase")    # claritynet --set-password
        self.assertTrue(owner.login("a brand new pass phrase", True, HOME))


class SessionLimits(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(self)
        self.path = folder_for(self) / "sessions.json"
        self.sessions = Sessions(self.path)

    def test_only_the_hash_is_stored(self):
        token = self.sessions.start(True)
        self.assertEqual(len(token), 43)                                         # 32 random bytes
        text = self.path.read_text(encoding="utf-8")
        self.assertNotIn(token, text)
        self.assertIn(auth.digest(token), text)
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertIsNone(self.sessions.check("made-up-" + token[8:]))
        self.assertIsNone(self.sessions.check(""))

    def test_kept_30_days_since_use_90_in_all(self):
        token = self.sessions.start(True)
        for _ in range(3):
            self.clock.move(29 * auth.DAY)
            self.assertIsNotNone(self.sessions.check(token))
        self.clock.move(2 * auth.DAY)                                            # 89 days: still fine
        session = self.sessions.check(token)
        self.assertEqual(round(session["max_age"]), auth.DAY)                    # its cookie ends with it
        self.clock.move(auth.DAY + 1)
        self.assertIsNone(self.sessions.check(token))
        idle = self.sessions.start(True)
        self.clock.move(30 * auth.DAY + 1)
        self.assertIsNone(self.sessions.check(idle))

    def test_not_kept_12_hours_since_use_24_in_all(self):
        token = self.sessions.start(False)
        self.clock.move(11 * auth.HOUR)
        self.assertIsNotNone(self.sessions.check(token))
        self.clock.move(11 * auth.HOUR)
        self.assertIsNotNone(self.sessions.check(token))
        self.clock.move(2 * auth.HOUR + 1)
        self.assertIsNone(self.sessions.check(token))
        idle = self.sessions.start(False)
        self.clock.move(12 * auth.HOUR + 1)
        self.assertIsNone(self.sessions.check(idle))

    def test_kept_cookie_is_sent_again_once_a_day(self):
        token = self.sessions.start(True)
        self.assertFalse(self.sessions.check(token)["renew"])
        self.clock.move(auth.DAY)
        self.assertTrue(self.sessions.check(token)["renew"])
        self.assertFalse(self.sessions.check(token)["renew"])
        brief = self.sessions.start(False)                                       # its cookie has no Max-Age to renew
        self.clock.move(11 * auth.HOUR)
        self.assertFalse(self.sessions.check(brief)["renew"])

    def test_a_clock_jump_forward_ends_sessions(self):
        token = self.sessions.start(True)
        self.clock.now += 400 * auth.DAY
        self.assertIsNone(self.sessions.check(token))

    def test_end(self):
        token = self.sessions.start(True)
        self.sessions.end(token)
        self.assertIsNone(self.sessions.check(token))
        self.assertNotIn(auth.digest(token), self.path.read_text(encoding="utf-8"))

    def test_least_recently_used_go_past_the_limit(self):
        with mock.patch.object(auth, "MOST_SESSIONS", 3):
            tokens = []
            for _ in range(4):
                tokens.append(self.sessions.start(True))
                self.clock.move(1)
        self.assertIsNone(self.sessions.check(tokens[0]))
        self.assertIsNotNone(self.sessions.check(tokens[3]))


class SessionWrites(unittest.TestCase):
    def setUp(self):
        self.clock = Clock(self)
        self.path = folder_for(self) / "sessions.json"

    def test_idle_polls_do_not_write(self):
        sessions = Sessions(self.path)
        token = sessions.start(True)
        with mock.patch.object(auth, "private_write", wraps=auth.private_write) as write:
            for _ in range(50):
                self.clock.move(1)
                self.assertIsNotNone(sessions.check(token))
            self.assertEqual(write.call_count, 0)
            self.clock.move(auth.SAVE_EVERY)
            sessions.check(token)
            self.assertEqual(write.call_count, 1)                                # at most every 2 minutes
            sessions.flush()                                                     # at stop: nothing new since
            self.assertEqual(write.call_count, 1)
            sessions.check(token)
            sessions.flush()
            self.assertEqual(write.call_count, 2)

    def test_kept_sessions_survive_a_restart(self):
        token = Sessions(self.path).start(True)
        self.clock.move(auth.HOUR)
        self.assertIsNotNone(Sessions(self.path).check(token))

    def test_broken_file_starts_empty_with_a_warning(self):
        self.path.write_text("{broken", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            sessions = Sessions(self.path)
        self.assertEqual(sessions.items, {})
        self.assertRegex(out.getvalue(), r"WARN  Sign-ins in sessions\.json could not be read")


class SessionManagement(unittest.TestCase):
    """#34: the list in Settings > Security, signing out others, a new password from the page or the command line."""

    def setUp(self):
        fast(self)
        quiet = mock.patch.object(auth, "log")                                  # "Password changed" lines
        quiet.start()
        self.addCleanup(quiet.stop)
        self.clock = Clock(self)
        self.folder = folder_for(self)
        self.owner = Auth(self.folder)
        self.owner.set(GOOD)
        self.sessions = self.owner.sessions

    def test_device_names(self):
        for agent, name in (("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0", "Edge on Windows"),
                            ("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36", "Chrome on Android"),
                            ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari on iPhone"),
                            ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox on macOS"),
                            ("Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0 Mobile Safari/537.36", "Samsung Internet on Android"),
                            ("Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox on Linux"),
                            ("curl/8.5.0", "Browser on unknown system"), ("", "Browser on unknown system"), (None, "Browser on unknown system")):
            self.assertEqual(auth.device_name(agent), name, agent)

    def test_list_shows_this_device_first_and_no_secrets(self):
        laptop = self.sessions.start(True, "Edge on Windows", "192.168.1.20")
        self.clock.move(60)
        phone = self.sessions.start(False, "Chrome on Android", "192.168.1.31")
        rows = self.sessions.public(laptop)
        self.assertEqual([(r["device"], r["address"], r["current"], r["last"]) for r in rows],
                         [("Edge on Windows", "192.168.1.20", True, self.clock.now - 60), ("Chrome on Android", "192.168.1.31", False, self.clock.now)])
        text = json.dumps(rows)
        for token in (laptop, phone):
            self.assertNotIn(token, text)
            self.assertNotIn(auth.digest(token), text)
        self.assertEqual(len({r["id"] for r in rows}), 2)

    def test_end_one_others_or_before_a_time(self):
        first, second, third = (self.sessions.start(True) for _ in range(3))
        self.sessions.end_id(self.sessions.public(second)[0]["id"])
        self.assertEqual([self.sessions.check(t) is not None for t in (first, second, third)], [True, False, True])
        self.sessions.end_others(first)
        self.assertEqual([self.sessions.check(t) is not None for t in (first, third)], [True, False])
        self.clock.move(5)
        later = self.sessions.start(True)
        self.sessions.end_before(self.clock.now)
        self.assertEqual([self.sessions.check(t) is not None for t in (first, later)], [False, True])
        self.assertNotIn(auth.digest(first), (self.folder / "sessions.json").read_text(encoding="utf-8"))

    def test_change_keeps_this_device_with_a_new_id_and_ends_the_others(self):
        here = self.sessions.start(False, "Edge on Windows", HOME)
        other = self.sessions.start(True, "Chrome on Android", "192.168.1.31")
        token, kept = self.owner.change(GOOD, "a brand new pass phrase", here, HOME)
        self.assertNotEqual(token, here)
        self.assertEqual([self.sessions.check(t) is not None for t in (here, other, token)], [False, False, True])
        self.assertEqual((kept, [(r["device"], r["address"]) for r in self.sessions.public(token)]), (False, [("Edge on Windows", HOME)]))
        self.assertTrue(Auth(self.folder).login("a brand new pass phrase", True, HOME))      # saved in auth.json

    def test_change_refusals(self):
        here = self.sessions.start(True)
        with mock.patch.object(auth, "verify", wraps=auth.verify) as checked, self.assertRaises(Refused) as refused:
            self.owner.change(GOOD, "short", here, HOME)
        self.assertEqual((refused.exception.status, refused.exception.field, checked.call_count), (400, "new", 0))   # no hash
        for _ in range(auth.FREE_TRIES):
            with self.assertRaises(Refused) as refused:
                self.owner.change("not the right one at all", "a brand new pass phrase", here, HOME)
            self.assertEqual((refused.exception.status, str(refused.exception), refused.exception.field),
                             (400, "Your current password is not right.", "current"))
        with self.assertRaises(Refused) as refused:                              # counted like wrong sign-ins
            self.owner.change(GOOD, "a brand new pass phrase", here, HOME)
        self.assertEqual((refused.exception.status, refused.exception.wait), (429, 30))
        self.assertIsNotNone(self.sessions.check(here))

    def test_set_password_from_the_command_line_ends_every_session(self):
        token = self.sessions.start(True)
        self.clock.move(1)
        auth.write_password(self.folder / "auth.json", "a brand new pass phrase", since=self.clock.now)   # claritynet --set-password
        self.assertIsNotNone(self.owner.check(token))                           # looked at again every RELOAD_EVERY seconds
        self.clock.move(auth.RELOAD_EVERY)
        self.assertIsNone(self.owner.check(token))
        again = Sessions(self.folder / "sessions.json")
        self.assertEqual(again.items, {})
        newer = self.owner.login("a brand new pass phrase", True, HOME)[1]
        self.assertIsNotNone(Auth(self.folder).check(newer))                    # a restart keeps sessions after the reset

    def test_a_server_that_was_stopped_drops_old_sessions_at_start(self):
        token = self.sessions.start(True)
        self.clock.move(1)
        auth.write_password(self.folder / "auth.json", "a brand new pass phrase", since=self.clock.now)
        self.assertIsNone(Auth(self.folder).check(token))

    def test_sign_ins_saved_before_the_list_still_load(self):
        path = self.folder / "old-sessions.json"
        path.write_text(json.dumps({"version": 1, "sessions": {"abc": {"keep": True, "start": self.clock.now, "used": self.clock.now, "sent": self.clock.now}}}), encoding="utf-8")
        rows = Sessions(path).public("")
        self.assertEqual([(r["device"], r["address"], len(r["id"])) for r in rows], [("Browser on unknown system", "", 12)])


class Cookies(unittest.TestCase):
    def test_flags(self):
        self.assertEqual(auth.cookie("abc", 2592000), "claritynet_sid=abc; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000")
        self.assertEqual(auth.cookie("abc"), "claritynet_sid=abc; HttpOnly; SameSite=Strict; Path=/")
        self.assertTrue(auth.cookie("", 0).endswith("Max-Age=0"))

    def test_reading_among_other_cookies(self):
        self.assertEqual(auth.cookie_value("theme=dark; claritynet_sid=abc-123; other"), "abc-123")
        self.assertEqual(auth.cookie_value("claritynet_sidx=1"), "")
        self.assertEqual(auth.cookie_value(None), "")

    def test_https_cookie_has_the_host_prefix_and_secure(self):
        self.assertEqual(auth.cookie("abc", 60, secure=True), "__Host-claritynet_sid=abc; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=60")
        both = "claritynet_sid=plain; __Host-claritynet_sid=safe"
        self.assertEqual((auth.cookie_value(both), auth.cookie_value(both, secure=True)), ("plain", "safe"))
        self.assertEqual(auth.cookie_value("claritynet_sid=plain", secure=True), "")    # HTTPS never takes the plain one


SECRET = "plum-vivid-otter-canal-secret"


class SecurityLog(unittest.TestCase):
    """#35: one entry per event, nothing secret, 500 entries and 90 days at most, wrong tries folded."""

    def setUp(self):
        fast(self)
        self.clock = Clock(self)
        self.folder = folder_for(self)
        self.owner = Auth(self.folder)
        for patcher in (mock.patch.object(auth, "log"),):
            patcher.start()
            self.addCleanup(patcher.stop)

    def entries(self):
        return json.loads((self.folder / "security.json").read_text(encoding="utf-8"))["entries"]

    def test_entry_per_event_and_nothing_secret(self):
        code = self.owner.new_code()
        with self.assertRaises(Refused):
            self.owner.setup(SECRET, "ZZZZ-ZZZZ", HOME, local=False, device="Chrome on Android")
        session = self.owner.setup(SECRET, code, HOME, local=False, device="Chrome on Android")
        with self.assertRaises(Refused):
            self.owner.login("not the right one at all", True, HOME, "Firefox on Windows")
        self.owner.login(SECRET, True, HOME, "Firefox on Windows")
        new = SECRET + " and more"
        renewed, _ = self.owner.change(SECRET, new, session, HOME, "Chrome on Android")
        token, _ = self.owner.tokens.make("Home Assistant", "read", 30)
        self.assertIsNone(self.owner.token("cn_" + "x" * 43, "192.168.1.9", "Browser on Linux"))
        self.assertEqual([(e["event"], e["who"], e["address"], e["device"]) for e in self.entries()], [
            ("code", "", HOME, "Chrome on Android"), ("setup", "owner", HOME, "Chrome on Android"),
            ("failed", "", HOME, "Firefox on Windows"), ("signin", "owner", HOME, "Firefox on Windows"),
            ("password", "owner", HOME, "Chrome on Android"), ("token_failed", "", "192.168.1.9", "Browser on Linux")])
        raw = (self.folder / "security.json").read_text(encoding="utf-8")
        stored = json.loads((self.folder / "auth.json").read_text(encoding="utf-8"))["password"]
        for secret in (SECRET, new, code, code.replace("-", ""), stored, stored.split("$")[-1], session, renewed,
                       auth.digest(session), token, auth.digest(token), "cn_" + "x" * 43):
            self.assertNotIn(secret, raw)
        if os.name == "posix":
            self.assertEqual(os.stat(self.folder / "security.json").st_mode & 0o777, 0o600)

    def test_wrong_passwords_fold_into_one_line_with_a_count(self):
        self.owner.set(SECRET)
        for _ in range(10):
            with self.assertRaises(Refused):
                self.owner.login("not the right one at all", True, HOME, "Chrome on Android")
            self.clock.move(self.owner.throttle.check(HOME) + 1)                # past each wait, within the hour of the last
        self.assertEqual([(e["event"], e.get("count", 1)) for e in self.entries()], [("failed", 10), ("lockout", 6)])
        with self.assertRaises(Refused):
            self.owner.login("not the right one at all", True, "192.168.1.30")  # another address: its own line
        self.clock.move(3600)
        with self.assertRaises(Refused):
            self.owner.login("not the right one at all", True, HOME)            # an hour later: a new line
        self.assertEqual([(e["event"], e["address"], e.get("count", 1)) for e in self.entries()][2:],
                         [("failed", "192.168.1.30", 1), ("failed", HOME, 1)])

    def test_500_entries_and_90_days_at_most(self):
        log = self.owner.security
        log.add("signin", "owner", HOME, "Old one")
        self.clock.move(91 * 86400)
        for n in range(510):
            log.add("signin", "owner", HOME, f"Device {n}")
        devices = [e["device"] for e in self.entries()]
        self.assertEqual((len(devices), devices[0], devices[-1]), (500, "Device 10", "Device 509"))
        self.clock.move(89 * 86400)
        log.add("signout", "owner", HOME)
        self.assertEqual(len(self.entries()), 500)                               # 89 days later: the count still bounds it
        self.clock.move(2 * 86400)
        log.add("signout", "owner", HOME)
        self.assertEqual([e["event"] for e in self.entries()], ["signout", "signout"])

    def test_pages_newest_first(self):
        log = self.owner.security
        for n in range(45):
            log.add("signin", "owner", HOME, f"Device {n}")
            self.clock.move(1)
        first, more = log.page()
        self.assertEqual((len(first), first[0]["device"], first[-1]["device"], more), (20, "Device 44", "Device 25", True))
        second, more = log.page(first[-1]["at"])
        self.assertEqual((second[0]["device"], more), ("Device 24", True))
        last, more = log.page(second[-1]["at"])
        self.assertEqual((len(last), last[-1]["device"], more), (5, "Device 0", False))

    def test_a_clock_that_does_not_move_keeps_the_order_and_the_pages(self):
        """Windows' clock in older Pythons moves in 16 ms steps: many entries can share one time."""
        log = self.owner.security
        for n in range(25):
            log.add("signin", "owner", HOME, f"Device {n}")                     # the fake clock stands still
        first, _ = log.page()
        second, more = log.page(first[-1]["at"])
        self.assertEqual([e["device"] for e in first + second], [f"Device {n}" for n in range(24, -1, -1)])
        self.assertFalse(more)

    def test_known_device_and_address(self):
        self.owner.set(SECRET)
        self.assertFalse(self.owner.security.known("Chrome on Android", HOME))
        self.owner.login(SECRET, True, HOME, "Chrome on Android")
        self.assertTrue(self.owner.security.known("Chrome on Android", HOME))
        self.assertFalse(self.owner.security.known("Chrome on Android", "192.168.1.30"))

    def test_broken_file_starts_empty_with_one_warning(self):
        (self.folder / "security.json").write_text("{broken", encoding="utf-8")
        self.assertEqual(self.owner.security.page(), ([], False))
        self.owner.security.page()
        auth.log.assert_called_once_with("WARN", "The security log security.json could not be read, so it starts again empty.")
        self.owner.security.add("signin", "owner", HOME)
        self.assertEqual(len(self.entries()), 1)

    def test_a_password_set_from_the_command_line_adds_to_the_same_file(self):
        self.owner.security.add("signin", "owner", HOME)
        auth.SecurityLog(self.folder / "security.json").add("password_reset", "command line")    # another process
        self.owner.security.add("signout", "owner", HOME)
        self.assertEqual([e["event"] for e in self.entries()], ["signin", "password_reset", "signout"])


class Tokens(unittest.TestCase):
    """#37: cn_ + 32 random bytes in base62, only the SHA-256 stored, rights, end dates, last use written lazily."""

    def setUp(self):
        self.clock = Clock(self)
        self.folder = folder_for(self)
        self.tokens = auth.Tokens(self.folder / "tokens.json")

    def stored(self):
        return json.loads((self.folder / "tokens.json").read_text(encoding="utf-8"))["tokens"]

    def test_format_and_hash_only_storage(self):
        token, row = self.tokens.make("  Home   Assistant ", "read", 90)
        self.assertRegex(token, r"^cn_[0-9A-Za-z]{43}$")
        self.assertNotEqual(token, self.tokens.make("Other", "read", 90)[0])
        self.assertEqual((row["name"], row["rights"], row["ends"] - row["made"], row["used"]), ("Home Assistant", "read", 90 * 86400, 0))
        raw = (self.folder / "tokens.json").read_text(encoding="utf-8")
        self.assertNotIn(token, raw)
        self.assertNotIn(token[3:], raw)
        self.assertEqual(self.stored()[0]["hash"], auth.digest(token))
        self.assertNotIn("hash", json.dumps(self.tokens.public()))
        if os.name == "posix":
            self.assertEqual(os.stat(self.folder / "tokens.json").st_mode & 0o777, 0o600)
        self.assertEqual(len(auth.base62(b"\xff" * 32)), 43)                    # 62^43 > 2^256: always 43 characters
        self.assertEqual(auth.base62(b"\x00" * 32), "0" * 43)

    def test_check_rights_and_end_dates(self):
        read, _ = self.tokens.make("Prometheus", "read", 30)
        change, _ = self.tokens.make("Script", "change", 0)
        self.assertEqual(self.tokens.check(read)[0]["rights"], "read")
        self.assertEqual(self.tokens.check(change)[0]["rights"], "change")
        self.assertEqual(self.tokens.check(read[:-1] + ("A" if read[-1] != "A" else "B")), (None, False))
        self.assertEqual(self.tokens.check("not-a-token"), (None, False))
        self.clock.move(30 * 86400)
        self.assertEqual(self.tokens.check(read), (None, True))                  # ended: refused at once
        self.assertIsNotNone(self.tokens.check(change)[0])                       # never ends
        self.tokens.remove(next(t["id"] for t in self.tokens.public() if t["name"] == "Script"))
        self.assertEqual(self.tokens.check(change), (None, False))               # removed: refused at once
        with self.assertRaises(ValueError):
            self.tokens.remove("gone")

    def test_refusals(self):
        for rights, days in (("admin", 30), ("read", 7), ("read", "30"), ("read", True)):
            with self.assertRaises(ValueError, msg=(rights, days)):
                self.tokens.make("x", rights, days)
        with self.assertRaises(Refused) as nameless:
            self.tokens.make("   ", "read", 30)
        self.assertEqual((nameless.exception.status, nameless.exception.field), (400, "name"))
        for n in range(auth.MOST_TOKENS):
            self.tokens.make(f"T{n}", "read", 0)
        with self.assertRaisesRegex(Refused, "25 tokens at most"):
            self.tokens.make("one more", "read", 0)

    def test_last_use_written_at_most_every_2_minutes(self):
        token, _ = self.tokens.make("Home Assistant", "read", 0)
        self.clock.move(10)
        self.tokens.check(token)
        self.assertEqual(self.stored()[0]["used"], 0)                           # not written yet
        self.assertEqual(self.tokens.public()[0]["used"], self.clock.now)       # but shown
        self.clock.move(120)
        self.tokens.check(token)
        self.assertEqual(self.stored()[0]["used"], self.clock.now)
        self.clock.move(5)
        self.tokens.check(token)
        self.tokens.flush()
        self.assertEqual(self.stored()[0]["used"], self.clock.now)
        again = auth.Tokens(self.folder / "tokens.json")                         # a restart keeps them
        self.assertEqual(again.check(token)[0]["name"], "Home Assistant")

    def test_wrong_tokens_count_as_wrong_tries_ended_ones_do_not(self):
        owner = Auth(None)
        with mock.patch.object(auth, "log"):
            token, _ = owner.tokens.make("Old", "read", 30)
            self.clock.move(31 * 86400)
            for _ in range(10):
                self.assertIsNone(owner.token(token, HOME))
            self.assertEqual(owner.throttle.check(HOME), 0)
            for _ in range(5):
                self.assertIsNone(owner.token("cn_wrong", HOME))
            with self.assertRaises(Refused) as waiting:
                owner.token(token, HOME)
        self.assertEqual((waiting.exception.status, waiting.exception.wait), (429, 30))


FAMILY = "kettle-meadow-lantern-pebble"
RFC_SECRET = b"12345678901234567890"              # RFC 6238 appendix B, SHA-1


def code_at(secret, now):
    """What the authenticator app shows at this time."""
    return auth.totp(base64.b32decode(secret), int(now // auth.TOTP_STEP))


class FamilyView(unittest.TestCase):
    """#38: a family (viewer) password signs in to look only; the owner's is checked first and the two never match."""

    def setUp(self):
        fast(self)
        self.clock = Clock(self)
        self.folder = folder_for(self)
        self.owner = Auth(self.folder)
        self.owner.set(GOOD)
        quiet = mock.patch.object(auth, "log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def test_off_by_default_then_family_signs_in_as_viewer(self):
        self.assertEqual(self.owner.status()["family"], False)
        with self.assertRaises(Refused):
            self.owner.login(FAMILY, True, HOME)
        self.owner.set_viewer(FAMILY, HOME, "Edge on Windows")
        self.assertEqual(self.owner.status()["family"], True)
        role, token = self.owner.login(FAMILY, True, HOME, "Safari on iPhone")
        self.assertEqual((role, self.owner.check(token)["role"]), ("viewer", "viewer"))
        role, token = self.owner.login(GOOD, True, HOME)
        self.assertEqual((role, self.owner.check(token)["role"]), ("owner", "owner"))
        stored = (self.folder / "auth.json").read_text(encoding="utf-8")
        self.assertNotIn("kettle", stored)
        self.assertTrue(json.loads(stored)["viewer"].startswith("scrypt$"))
        again = Auth(self.folder)                                                # kept over a restart
        self.assertEqual(again.login(FAMILY, True, HOME)[0], "viewer")
        events = [(e["event"], e["who"]) for e in self.owner.security.page()[0]]
        self.assertIn(("viewer_on", "owner"), events)
        self.assertIn(("signin", "family"), events)

    def test_rules_and_never_the_owners(self):
        with self.assertRaises(Refused) as short:
            self.owner.set_viewer("too short", HOME)
        self.assertEqual((short.exception.status, short.exception.field), (400, "password"))
        with self.assertRaises(Refused) as same:
            self.owner.set_viewer(GOOD, HOME)
        self.assertEqual(str(same.exception), "Pick a different password from yours.")
        self.owner.set_viewer(FAMILY, HOME)
        token = self.owner.login(GOOD, True, HOME)[1]
        with self.assertRaises(Refused) as taken:                               # nor the other way round
            self.owner.change(GOOD, FAMILY, token, HOME)
        self.assertEqual((str(taken.exception), taken.exception.field), ("Pick a different password from the family one.", "new"))

    def test_new_family_password_or_off_ends_family_sessions_only(self):
        self.owner.set_viewer(FAMILY, HOME)
        owner = self.owner.login(GOOD, True, HOME)[1]
        family = self.owner.login(FAMILY, True, HOME)[1]
        self.owner.set_viewer("another family pass phrase", HOME)
        self.assertIsNone(self.owner.check(family))
        self.assertIsNotNone(self.owner.check(owner))
        with self.assertRaises(Refused):
            self.owner.login(FAMILY, True, HOME)
        family = self.owner.login("another family pass phrase", True, HOME)[1]
        self.owner.set_viewer(None, HOME)
        self.assertIsNone(self.owner.check(family))
        self.assertIsNotNone(self.owner.check(owner))
        self.assertEqual(self.owner.status()["family"], False)
        with self.assertRaises(Refused):
            self.owner.login("another family pass phrase", True, HOME)
        self.assertEqual([e["event"] for e in self.owner.security.page()[0] if e["event"].startswith("viewer")],
                         ["viewer_off", "viewer_changed", "viewer_on"])

    def test_a_wrong_password_is_one_wrong_try(self):
        self.owner.set_viewer(FAMILY, HOME)
        for _ in range(4):
            with self.assertRaises(Refused):
                self.owner.login("not the password at all", True, HOME)
        self.assertEqual(self.owner.throttle.check(HOME), 0)                    # two hashes checked, one try counted

    def test_old_sessions_are_the_owners(self):
        token = self.owner.sessions.start(True)
        data = json.loads((self.folder / "sessions.json").read_text(encoding="utf-8"))
        for item in data["sessions"].values():
            del item["role"]
        (self.folder / "sessions.json").write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(Sessions(self.folder / "sessions.json").check(token)["role"], "owner")


class TwoStep(unittest.TestCase):
    """#39: TOTP codes (RFC 6238) after the password, recovery codes, and the window and replay rules."""

    def setUp(self):
        fast(self)
        self.clock = Clock(self)
        self.folder = folder_for(self)
        self.owner = Auth(self.folder)
        self.owner.set(GOOD)
        quiet = mock.patch.object(auth, "log")
        quiet.start()
        self.addCleanup(quiet.stop)

    def turn_on(self):
        secret = self.owner.two_step_begin()
        codes = self.owner.two_step_confirm(code_at(secret, self.clock.now), HOME)
        self.clock.move(auth.TOTP_STEP)                                         # the confirming code is used up
        return secret, codes

    def test_rfc_6238_values(self):
        for at, eight in ((59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"),
                          (2000000000, "69279037"), (20000000000, "65353130")):
            self.assertEqual(auth.totp(RFC_SECRET, at // 30), eight[-6:], at)     # 6 digits: the last 6 of RFC's 8

    def test_window_one_step_either_side_and_once_only(self):
        now = 1111111111
        for move, right in ((-60, False), (-30, True), (0, True), (30, True), (60, False)):
            code = auth.totp(RFC_SECRET, int((now + move) // 30))
            self.assertEqual(auth.check_totp(RFC_SECRET, code, now) is not None, right, move)
        step = auth.check_totp(RFC_SECRET, "050 471", now)                     # spaces don't matter
        self.assertEqual(step, now // 30)
        self.assertIsNone(auth.check_totp(RFC_SECRET, "050471", now, last=step))    # used: never again
        for bad in ("", "12345", "1234567", "abcdef", None):
            self.assertIsNone(auth.check_totp(RFC_SECRET, bad, now))

    def test_set_up_shows_a_secret_and_turns_on_only_with_a_right_code(self):
        secret = self.owner.two_step_begin()
        self.assertRegex(secret, r"^[A-Z2-7]{32}$")
        self.assertEqual(self.owner.status()["two_step"], {"on": False, "left": 0})
        with self.assertRaises(Refused) as wrong:
            self.owner.two_step_confirm("000000" if code_at(secret, self.clock.now) != "000000" else "111111", HOME)
        self.assertEqual((wrong.exception.status, str(wrong.exception)), (400, "That code is not right."))
        self.assertEqual(self.owner.status()["two_step"]["on"], False)
        codes = self.owner.two_step_confirm(code_at(secret, self.clock.now), HOME)
        self.assertEqual(len(codes), 10)
        for code in codes:
            self.assertRegex(code, r"^[2-9A-HJ-NP-Z]{5}-[2-9A-HJ-NP-Z]{5}$")
        self.assertEqual(self.owner.status()["two_step"], {"on": True, "left": 10})
        stored = json.loads((self.folder / "auth.json").read_text(encoding="utf-8"))
        self.assertEqual(stored["two_step"]["secret"], secret)
        self.assertFalse(any(code.replace("-", "") in json.dumps(stored) for code in codes))     # hashes only
        with self.assertRaises(Refused):
            self.owner.two_step_begin()                                         # on already
        self.assertEqual(Auth(self.folder).status()["two_step"]["on"], True)    # kept over a restart

    def test_set_up_ends_after_15_minutes(self):
        secret = self.owner.two_step_begin()
        self.clock.move(auth.TWO_STEP_SETUP + 1)
        with self.assertRaisesRegex(Refused, "took too long"):
            self.owner.two_step_confirm(code_at(secret, self.clock.now), HOME)

    def test_password_alone_gives_no_session(self):
        secret, _ = self.turn_on()
        what, pending = self.owner.login(GOOD, True, HOME, "Chrome on Android")
        self.assertEqual(what, "code")
        self.assertEqual(self.owner.sessions.items, {})                          # no session from the password alone
        self.assertIsNone(self.owner.check(pending))                            # the pending token is no session
        with self.assertRaises(Refused) as wrong:
            self.owner.login_code(pending, "000000" if code_at(secret, self.clock.now) != "000000" else "111111", "", HOME)
        self.assertEqual((wrong.exception.status, wrong.exception.field), (401, "code"))
        token, kept = self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME, "Chrome on Android")
        self.assertEqual((self.owner.check(token)["role"], kept), ("owner", True))
        with self.assertRaises(Refused) as used:                                # the pending token works once
            self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME)
        self.assertEqual(used.exception.field, "pending")
        events = [e["event"] for e in self.owner.security.page()[0]]
        self.assertEqual(events[:2], ["signin", "code_failed"])
        self.assertEqual(events.count("signin"), 1)

    def test_the_same_code_signs_in_once(self):
        secret, _ = self.turn_on()
        code = code_at(secret, self.clock.now)
        self.owner.login_code(self.owner.login(GOOD, True, HOME)[1], code, "", HOME)
        pending = self.owner.login(GOOD, True, HOME)[1]
        with self.assertRaises(Refused) as again:
            self.owner.login_code(pending, code, "", HOME)
        self.assertEqual(again.exception.field, "code")
        self.clock.move(auth.TOTP_STEP)
        self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME)     # the next code works
        self.assertEqual(Auth(self.folder).two["last"], int(self.clock.now // 30))    # remembered over a restart

    def test_recovery_codes_work_once(self):
        _, codes = self.turn_on()
        token, _ = self.owner.login_code(self.owner.login(GOOD, False, HOME)[1], "", codes[3].lower().replace("-", " "), HOME)
        self.assertIsNotNone(self.owner.check(token))
        self.assertEqual(self.owner.status()["two_step"]["left"], 9)
        with self.assertRaises(Refused) as used:
            self.owner.login_code(self.owner.login(GOOD, False, HOME)[1], "", codes[3], HOME)
        self.assertEqual((used.exception.status, used.exception.field), (401, "recovery"))
        self.assertIn("recovery_used", [e["event"] for e in self.owner.security.page()[0]])

    def test_recovery_codes_are_kept_as_salted_hashes(self):
        _, codes = self.turn_on()
        kept = Auth(self.folder).two["recovery"]
        self.assertEqual(len({key.rpartition("$")[0] for key in kept}), 1)              # one salt and set of values
        kind, params, salt, _ = auth.parse(kept[0])
        self.assertEqual((kind, params, len(salt)), ("scrypt", auth.RECOVERY_SCRYPT, 16))
        text = (self.folder / "auth.json").read_text(encoding="utf-8")
        self.assertFalse(any(code.replace("-", "") in text or auth.digest(code.replace("-", "")) in text for code in codes))
        self.assertEqual(auth.recovery_hash(codes[0], ["not a hash", *kept]), kept[0].rpartition("$")[2])
        self.assertEqual(auth.recovery_hash(codes[0], ["0" * 64]), "")                 # unreadable keys: no code matches

    def test_a_pending_sign_in_ends(self):
        secret, _ = self.turn_on()
        pending = self.owner.login(GOOD, True, HOME)[1]
        self.clock.move(auth.PENDING_LIFE)
        with self.assertRaises(Refused) as late:
            self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME)
        self.assertEqual((late.exception.status, late.exception.field), (401, "pending"))
        pending = self.owner.login(GOOD, True, HOME)[1]
        with self.assertRaises(Refused) as elsewhere:                           # only where the password was typed
            self.owner.login_code(pending, code_at(secret, self.clock.now), "", "192.168.1.99")
        self.assertEqual(elsewhere.exception.field, "pending")

    def test_wrong_codes_count_as_wrong_tries(self):
        secret, _ = self.turn_on()
        wrong = "000000" if code_at(secret, self.clock.now) != "000000" else "111111"
        pending = self.owner.login(GOOD, True, HOME)[1]
        fields = []
        for _ in range(5):
            with self.assertRaises(Refused) as no:
                self.owner.login_code(pending, wrong, "", HOME)
            fields.append(no.exception.field)
        self.assertEqual(fields, ["code"] * 5)
        with self.assertRaises(Refused) as waiting:                             # 5 wrong: the throttle waits
            self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME)
        self.assertEqual(waiting.exception.status, 429)
        self.clock.move(auth.FIRST_WAIT)
        with self.assertRaises(Refused) as gone:                                # and the password must be typed again
            self.owner.login_code(pending, code_at(secret, self.clock.now), "", HOME)
        self.assertEqual(gone.exception.field, "pending")

    def test_turning_off_needs_the_password(self):
        self.turn_on()
        with self.assertRaises(Refused) as wrong:
            self.owner.two_step_off("not the password at all", HOME)
        self.assertEqual((wrong.exception.status, wrong.exception.field), (400, "password"))
        self.owner.two_step_off(GOOD, HOME)
        self.assertEqual(self.owner.status()["two_step"], {"on": False, "left": 0})
        self.assertEqual(self.owner.login(GOOD, True, HOME)[0], "owner")
        self.assertEqual([e["event"] for e in self.owner.security.page()[0] if e["event"].startswith("two_step")],
                         ["two_step_off", "two_step_on"])

    def test_family_view_stays_password_only(self):
        self.turn_on()
        self.owner.set_viewer(FAMILY, HOME)
        self.assertEqual(self.owner.login(FAMILY, True, HOME)[0], "viewer")

    def test_a_broken_two_step_part_stops_the_start(self):
        self.turn_on()
        data = json.loads((self.folder / "auth.json").read_text(encoding="utf-8"))
        data["two_step"]["secret"] = "not base32!"
        (self.folder / "auth.json").write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(AuthError):
            Auth(self.folder)

    def test_set_password_keeps_two_step_and_the_family_password(self):
        self.turn_on()
        self.owner.set_viewer(FAMILY, HOME)
        auth.write_password(self.folder / "auth.json", "a brand new pass phrase", since=self.clock.now)
        again = Auth(self.folder)
        self.assertEqual(again.status(), {"family": True, "two_step": {"on": True, "left": 10}})
        auth.write_password(self.folder / "auth.json", "a brand new pass phrase", since=self.clock.now, two_step=None)
        self.assertEqual(Auth(self.folder).status()["two_step"]["on"], False)

    def test_otp_address(self):
        self.assertEqual(auth.otp_uri("JBSWY3DPEHPK3PXP", "my nas"),
                         "otpauth://totp/ClarityNet:my%20nas?secret=JBSWY3DPEHPK3PXP&issuer=ClarityNet&algorithm=SHA1&digits=6&period=30")


class ActionCodes(unittest.TestCase):
    """#44: the one-time codes on "It's mine" buttons: once, a day, one device, hashes only, at most 500."""

    def test_once_for_its_own_device_then_already_done(self):
        codes = auth.ActionCodes()
        tv, nas = codes.make("aa:aa:aa:aa:aa:aa", now=1000), codes.make("bb:bb:bb:bb:bb:bb", now=1000)
        self.assertGreaterEqual(len(tv), 43)                                   # 32 random bytes
        self.assertEqual(codes.use(nas, now=1001), ("bb:bb:bb:bb:bb:bb", "known"))   # each code names only its device
        self.assertEqual(codes.use(tv, now=1001), ("aa:aa:aa:aa:aa:aa", "known"))
        for code in (tv, nas):
            with self.assertRaises(Refused) as caught:
                codes.use(code, now=1002)
            self.assertEqual((caught.exception.status, str(caught.exception)), (410, auth.ALREADY_DONE))
        with self.assertRaises(ValueError):
            codes.make("aa:aa:aa:aa:aa:aa", "forget")                         # one action only

    def test_too_old_unknown_and_odd_codes(self):
        codes = auth.ActionCodes()
        code = codes.make("aa:aa:aa:aa:aa:aa", now=1000)
        for given, now in ((code, 1000 + auth.ACTION_LIFE), ("x" * 43, 1001), ("", 1001), (None, 1001), ("y" * 500, 1001)):
            with self.assertRaises(Refused) as caught:
                codes.use(given, now=now)
            self.assertEqual((caught.exception.status, str(caught.exception)), (410, auth.TOO_OLD), given)
        self.assertEqual(codes.items, {})                                      # the old one is gone

    def test_hashes_only_and_read_back(self):
        codes = auth.ActionCodes()
        code = codes.make("aa:aa:aa:aa:aa:aa", now=time.time())
        saved = json.loads(json.dumps(codes.saved()))
        self.assertNotIn(code, json.dumps(saved))
        self.assertEqual(set(saved[0]), {"hash", "key", "action", "made", "used"})
        again = auth.ActionCodes(saved + [{"hash": "x"}, 7, {"hash": "y", "key": "k", "action": "forget", "made": 1, "used": False}])
        self.assertEqual(len(again.items), 1)                                  # odd entries are skipped
        self.assertEqual(again.use(code), ("aa:aa:aa:aa:aa:aa", "known"))

    def test_at_most_500_the_oldest_go_first(self):
        codes = auth.ActionCodes()
        first = codes.make("aa:aa:aa:aa:aa:00", now=1000)
        for n in range(auth.MOST_ACTIONS):
            codes.make(f"aa:aa:aa:aa:{n // 256:02x}:{n % 256:02x}", now=1001 + n)
        self.assertEqual(len(codes.items), auth.MOST_ACTIONS)
        with self.assertRaises(Refused):
            codes.use(first, now=2000)


if __name__ == "__main__":
    unittest.main()
