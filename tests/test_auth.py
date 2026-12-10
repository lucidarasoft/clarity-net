# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""auth.py: password rules and hashes, auth.json, the setup code, and sessions (limits, writes, restarts)."""

import base64
import contextlib
import io
import json
import os
import threading
import time
import unittest
from unittest import mock

import support
from claritynet import auth
from claritynet.auth import Auth, AuthError, Refused, Sessions, SetupCode

GOOD = "plum-vivid-otter-canal"
FAST = (2 ** 10, 8, 1)                            # scrypt values small enough for many tests; one test uses the real ones


def folder_for(test):
    path = support.SANDBOX / f"auth-{test.id()}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def fast(test):
    patcher = mock.patch.object(auth, "SCRYPT", FAST)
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
                                  ("my ClarityNet box 2026", "ClarityNet"), ("PasswordPassword", "too common"),
                                  ("correct horse battery staple", "too common"), ("1234567890123456", "too common"),
                                  ("ünïcödé wörds ok", None), ("🐱🐶🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸🐵", None),
                                  ("🐱🐶🐭🐹🐰🦊🐻🐼🐨🐯🦁🐮🐷🐸", "at least 15")):
            reason = auth.check_rules(password)
            if refused is None:
                self.assertIsNone(reason, password)
            else:
                self.assertIn(refused, reason or "", password)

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
            owner.login(GOOD, True)
        self.assertTrue(owner.login("a brand new pass phrase", True))

    def test_a_deleted_file_keeps_the_password(self):
        owner = Auth(self.folder)
        owner.set(GOOD)
        (self.folder / "auth.json").unlink()
        self.assertFalse(owner.needed())                                         # never reopens setup by itself

    def test_old_hash_is_redone_at_sign_in(self):
        with mock.patch.object(auth, "best", return_value=("pbkdf2-sha256", (1000,))):
            auth.write_password(self.folder / "auth.json", GOOD)
        owner = Auth(self.folder)
        owner.login(GOOD, True)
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
        token = self.owner.setup(GOOD, "", local=True)
        self.assertEqual(len(token), 43)
        self.assertFalse(self.owner.needed())
        self.assertIsNotNone(self.owner.sessions.check(token))
        with self.assertRaises(Refused) as again:                                # a second browser, just after
            self.owner.setup(GOOD, "", local=True)
        self.assertEqual((again.exception.status, str(again.exception)), (409, "Already set up. Sign in."))

    def test_remote_needs_the_code_and_it_works_once(self):
        code = self.owner.new_code()
        with self.assertRaises(Refused) as wrong:
            self.owner.setup(GOOD, "AAAA-AAAA", local=False)
        self.assertEqual((wrong.exception.status, str(wrong.exception), wrong.exception.field), (400, "That setup code is not right.", "code"))
        with self.assertRaises(Refused) as weak:                                 # right code, refused password: the code stays usable
            self.owner.setup("short", code.lower().replace("-", " "), local=False)
        self.assertEqual(weak.exception.field, "password")
        self.owner.setup(GOOD, code.lower(), local=False)
        with self.assertRaises(Refused):
            self.owner.setup(GOOD, code, local=False)

    def test_five_wrong_codes_block_for_15_minutes(self):
        code = SetupCode()
        for _ in range(4):
            with self.assertRaises(Refused) as wrong:
                code.check("ZZZZ-ZZZZ")
            self.assertEqual(wrong.exception.status, 400)
        with self.assertRaises(Refused) as blocked:
            code.check("ZZZZ-ZZZZ")
        self.assertEqual((blocked.exception.status, blocked.exception.wait), (429, 900))
        auth.log.assert_called_once_with("WARN", "Setup blocked for 15 minutes after 5 wrong setup codes.")
        self.clock.move(600)
        with self.assertRaises(Refused) as still:
            code.check(str(code))                                                # even the right code waits
        self.assertEqual(still.exception.status, 429)
        self.clock.move(301)
        code.check(str(code))

    def test_code_ends_after_an_hour(self):
        code = SetupCode()
        self.clock.move(3601)
        with self.assertRaisesRegex(Refused, "expired"):
            code.check(str(code))

    def test_no_code_made_means_no_remote_setup(self):
        with self.assertRaises(Refused):
            self.owner.setup(GOOD, "", local=False)

    def test_sign_in(self):
        self.owner.set(GOOD)
        with self.assertRaises(Refused) as wrong:
            self.owner.login("not the password at all", True)
        self.assertEqual((wrong.exception.status, str(wrong.exception)), (401, "That password is not right."))
        first, second = self.owner.login(GOOD, True), self.owner.login(GOOD, True)
        self.assertNotEqual(first, second)                                       # a new ID every time
        with self.assertRaisesRegex(Refused, "Set up first"):
            Auth(None).login(GOOD, True)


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


class Cookies(unittest.TestCase):
    def test_flags(self):
        self.assertEqual(auth.cookie("abc", 2592000), "claritynet_sid=abc; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000")
        self.assertEqual(auth.cookie("abc"), "claritynet_sid=abc; HttpOnly; SameSite=Strict; Path=/")
        self.assertTrue(auth.cookie("", 0).endswith("Max-Age=0"))

    def test_reading_among_other_cookies(self):
        self.assertEqual(auth.cookie_value("theme=dark; claritynet_sid=abc-123; other"), "abc-123")
        self.assertEqual(auth.cookie_value("claritynet_sidx=1"), "")
        self.assertEqual(auth.cookie_value(None), "")


if __name__ == "__main__":
    unittest.main()
