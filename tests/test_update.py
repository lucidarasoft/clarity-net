# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""update.py and ed25519.py: signatures, the signed manifest, how this copy was installed, checking, the download,
the switch to the new version, what the last update did, Later, the notices, and when automatic updates act.
No test uses the network: requests go to fakes."""

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import support
from claritynet import ed25519, update
from claritynet.store import Store
from claritynet.system import ScanError

SEED = bytes(range(32))                         # a throwaway key for the tests
PUBLIC = ed25519.public_key(SEED)
KEY_ID = hashlib.sha256(PUBLIC).hexdigest()[:16]
DAY = update.DAY


def manifest(version="1.2.0", **fields):
    data = {"format": 1, "version": version, "build": "261208-1012-run61.1", "published": 1_790_000_000,
            "url": f"https://github.com/lucidarasoft/clarity-net/releases/tag/v{version}", "notes": ["One thing", "- Another (#12)"],
            "level": "normal", "reason": "", "needed": [],
            "files": {"installer": {"name": f"ClarityNet-Setup-{version}.exe", "size": 5, "sha256": hashlib.sha256(b"setup").hexdigest()},
                      "pyz": {"name": f"claritynet-{version}.pyz", "size": 3, "sha256": hashlib.sha256(b"pyz").hexdigest()},
                      "wheel": {"name": f"claritynet-{version}-py3-none-any.whl", "size": 5, "sha256": hashlib.sha256(b"wheel").hexdigest()}}}
    data.update(fields)
    return data


def signed(data, seed=SEED):
    raw = json.dumps(data).encode("utf-8")
    key = hashlib.sha256(ed25519.public_key(seed)).hexdigest()[:16]
    return raw, json.dumps({"key": key, "sig": base64.b64encode(ed25519.sign(seed, raw)).decode()}).encode()


class Keys(unittest.TestCase):
    """Every test here trusts the throwaway key only."""

    def setUp(self):
        patch = mock.patch.object(update, "KEYS", {KEY_ID: PUBLIC.hex()})
        patch.start()
        self.addCleanup(patch.stop)


class Ed25519(unittest.TestCase):
    VECTORS = (   # RFC 8032 section 7.1, tests 1 to 3: (private seed, public key, message, signature)
        ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
         "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
         "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
         "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    )

    def test_rfc_8032_vectors(self):
        for seed, public, message, signature in self.VECTORS:
            seed, public, message, signature = map(bytes.fromhex, (seed, public, message, signature))
            self.assertEqual(ed25519.public_key(seed), public)
            self.assertEqual(ed25519.sign(seed, message), signature)
            self.assertTrue(ed25519.verify(public, message, signature))

    def test_anything_changed_fails(self):
        signature = ed25519.sign(SEED, b"claritynet")
        self.assertFalse(ed25519.verify(PUBLIC, b"claritynot", signature))
        self.assertFalse(ed25519.verify(PUBLIC, b"claritynet", signature[:-1] + bytes([signature[-1] ^ 1])))
        self.assertFalse(ed25519.verify(ed25519.public_key(b"\x01" * 32), b"claritynet", signature))
        for bad in (b"", signature[:10], "text", None):                  # wrong shapes: False, never an exception
            self.assertFalse(ed25519.verify(PUBLIC, b"claritynet", bad))
        self.assertFalse(ed25519.verify(b"\xff" * 32, b"claritynet", signature))

    def test_the_release_keys_are_pinned(self):
        """A change to the trusted keys shows up plainly in review (CONTRIBUTING.md > Signing key)."""
        self.assertEqual(sorted(update.KEYS), ["307b32a43d2cbb06", "9f05f002189b8e2b"])
        for key_id, public in update.KEYS.items():
            self.assertEqual(hashlib.sha256(bytes.fromhex(public)).hexdigest()[:16], key_id)


class Manifest(Keys):
    def test_note_groups_are_tidied_and_kept_to_40_lines(self):
        groups = [{"title": "Server mode", "notes": ["x"] * 30}, {"title": "T" * 200, "notes": ["y"] * 30}, "bad",
                  {"title": "Empty", "notes": []}, {"title": "No list", "notes": "z"}]
        got = update.note_groups(groups, ["ignored"])
        self.assertEqual([(g["title"], len(g["notes"])) for g in got], [("Server mode", 30), ("T" * 80, 10)])
        self.assertEqual(update.note_groups(None, ["One"]), [{"title": "", "notes": ["One"]}])
        self.assertEqual(update.note_groups("bad", []), [])
        got = update.read_manifest(*signed(manifest(notes=["One", "Two"], sections=[{"title": "Alerts", "notes": ["One", "Two"]}])))
        self.assertEqual(got["sections"], [{"title": "Alerts", "notes": ["One", "Two"]}])

    def test_a_signed_manifest_is_read_and_tidied(self):
        got = update.read_manifest(*signed(manifest(level="loud", reason="x" * 500, notes=["a"] * 60,
                                                     needed=[{"below": "1.1.2", "level": "critical", "reason": "Fix"}, {"below": "x", "level": "critical"}])))
        self.assertEqual(got["version"], "1.2.0")
        self.assertEqual(got["level"], "normal")                       # an unknown level counts as normal
        self.assertEqual(len(got["reason"]), 200)
        self.assertEqual(len(got["notes"]), 40)
        self.assertEqual(got["sections"], [{"title": "", "notes": ["a"] * 40}])     # no groups: one list, no title made up
        self.assertEqual(got["needed"], [{"below": "1.1.2", "level": "critical", "reason": "Fix"}])
        self.assertEqual(set(got["files"]), {"installer", "pyz", "wheel"})

    def test_anything_untrusted_is_refused_with_a_reason(self):
        raw, sig = signed(manifest())
        other = signed(manifest(), seed=b"\x02" * 32)[1]
        cases = {"isn't signed": (raw.replace(b"1.2.0", b"9.9.9"), sig), "isn't signed by": (raw, other),
                 "can't be read": (raw, b"not json"), "wrong size": (b"x" * (update.MAX_MANIFEST + 1), sig)}
        for words, (data, signature) in cases.items():
            with self.assertRaises(ValueError) as refused:
                update.read_manifest(data, signature)
            self.assertIn(words.split()[0], str(refused.exception))
        for bad in (manifest(format=2), manifest(version="1.2"), manifest(files={"pyz": {"name": "../x", "size": 3, "sha256": "0" * 64}}),
                    manifest(files={"pyz": {"name": "a.pyz", "size": 0, "sha256": "0" * 64}}), manifest(files=[])):
            with self.assertRaises(ValueError):
                update.read_manifest(*signed(bad))

    def test_versions(self):
        self.assertEqual(update.version_tuple("1.10.2"), (1, 10, 2))
        self.assertIsNone(update.version_tuple("1.1.dev0"))
        self.assertTrue(update.newer("1.10.0", "1.9.9"))
        self.assertFalse(update.newer("1.2.0", "1.2.0"))
        self.assertFalse(update.newer("1.2.0", "1.1.dev0"))             # a source checkout is never offered updates

    def test_a_level_stays_for_older_versions(self):
        m = update.read_manifest(*signed(manifest("1.2.4", needed=[{"below": "1.2.3", "level": "critical", "reason": "Security"},
                                                                     {"below": "1.2.1", "level": "important", "reason": "Data"}])))
        self.assertEqual(update.level_for(m, "1.2.0"), ("critical", "Security"))
        self.assertEqual(update.level_for(m, "1.2.3"), ("normal", ""))     # already has the fix
        m["level"], m["reason"] = "important", "Times"
        self.assertEqual(update.level_for(m, "1.2.3"), ("important", "Times"))


class Policy(unittest.TestCase):
    def decide(self, **changes):
        state = dict(auto=True, can=True, level="normal", age=2 * DAY, downloaded=True, limited_now=False, admin=False, busy=False,
                     view_age=update.CALM + 1, ready_age=0, later_until=0, now=1000.0, tries=0)
        state.update(changes)
        return update.policy(**state)

    def test_when_automatic_updates_act(self):
        self.assertEqual(self.decide(), "install")
        self.assertEqual(self.decide(auto=False), "idle")                # Off: never by itself, whatever the level
        self.assertEqual(self.decide(auto=False, level="critical"), "idle")
        self.assertEqual(self.decide(can=False), "idle")
        self.assertEqual(self.decide(age=DAY - 1), "idle")               # a normal release waits a day
        self.assertEqual(self.decide(age=60, level="important"), "install")
        self.assertEqual(self.decide(age=60, level="critical"), "install")
        self.assertEqual(self.decide(downloaded=False), "download")
        self.assertEqual(self.decide(downloaded=False, limited_now=True), "idle")
        self.assertEqual(self.decide(admin=True), "idle")                # Windows asks for approval: a click
        self.assertEqual(self.decide(busy=True), "wait")
        self.assertEqual(self.decide(view_age=60), "wait")               # someone is looking
        self.assertEqual(self.decide(view_age=60, ready_age=3 * DAY), "countdown")
        self.assertEqual(self.decide(view_age=60, ready_age=update.HOUR, level="critical"), "countdown")
        self.assertEqual(self.decide(later_until=2000.0), "idle")
        self.assertEqual(self.decide(tries=2), "idle")                   # two failed tries: wait for a click

    def test_a_server_installs_at_night(self):
        """#21: server mode installs from 2 to 5 am, server time; a critical release doesn't wait for the night."""
        for hour, expected in ((1, "wait"), (2, "install"), (4, "install"), (5, "wait"), (14, "wait"), (23, "wait")):
            self.assertEqual(self.decide(night=True, hour=hour), expected, hour)
            self.assertEqual(self.decide(night=False, hour=hour), "install", hour)       # desktop: any calm moment
        self.assertEqual(self.decide(night=True, hour=14, level="important"), "wait")
        self.assertEqual(self.decide(night=True, hour=14, level="critical"), "install")
        self.assertEqual(self.decide(night=True, hour=14, level="critical", view_age=60, ready_age=update.HOUR), "countdown")
        self.assertEqual(self.decide(night=True, hour=3, age=DAY - 1), "idle")          # the day's wait still applies
        self.assertEqual(self.decide(night=True, hour=14, downloaded=False), "download")   # a download may come any time

    def test_installs_spread_over_the_second_day(self):
        slot = 6 * update.HOUR                                            # this copy's own place in the rollout
        self.assertEqual(self.decide(age=DAY + 5 * update.HOUR, slot=slot), "idle")
        self.assertEqual(self.decide(age=DAY + 7 * update.HOUR, slot=slot), "install")
        self.assertEqual(self.decide(age=60, slot=slot, level="critical"), "install")   # security fixes never wait
        self.assertEqual(self.decide(age=DAY + 7 * update.HOUR, slot=slot, downloaded=False), "download")


class How(unittest.TestCase):
    def how(self, kind, path, **env):
        with mock.patch.object(update, "__version__", "1.2.3"), mock.patch.object(update, "program", return_value=(kind, path)), \
                mock.patch.dict(os.environ, env):
            return update.how()

    def test_source_and_environment(self):
        self.assertEqual(update.how()["how"], "source")                 # the tests run a checkout ("1.1.dev0")
        self.assertEqual(self.how("checkout", Path("run.py"))["how"], "source")
        docker = self.how("package", Path("x"), CLARITYNET_INSTALL="docker")
        self.assertEqual((docker["how"], docker["command"]), ("docker", "docker compose pull && docker compose up -d"))
        self.assertEqual(self.how("package", Path("x"), CLARITYNET_INSTALL="Home-Assistant")["how"], "home-assistant")
        self.assertEqual(docker["also"], "docker pull ghcr.io/lucidarasoft/claritynet:1")
        service = self.how("pyz", Path("/opt/claritynet/claritynet.pyz"), CLARITYNET_INSTALL="systemd")
        self.assertEqual((service["how"], service["command"]), ("systemd", ""))
        with mock.patch.object(update, "program", return_value=("pyz", Path("x"))):
            self.assertEqual(update.file_kind("systemd"), "pyz")                     # the .pyz in /opt/claritynet/
        with mock.patch.object(update, "program", return_value=("package", Path("x"))):
            self.assertEqual(update.file_kind("systemd"), "wheel")                   # pipx --global

    def test_windows_installer_for_one_user_or_everyone(self):
        exe = support.SANDBOX / "ClarityNet" / "ClarityNet.exe"
        for mode, expected in (("user", "installer-user"), ("all", "installer-all"), ("", "folder")):
            with mock.patch.object(update, "installed_for", return_value=mode) as found:
                self.assertEqual(self.how("frozen", exe)["how"], expected)
            found.assert_called_once_with(exe.parent)

    def test_installed_for_reads_the_uninstall_key_of_this_folder(self):
        class Key:
            def __init__(self, location):
                self.location = location

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def open_key(root, path, reserved, access):
            if root not in places:
                raise OSError
            return Key(places[root])
        winreg = mock.Mock(HKEY_CURRENT_USER=1, HKEY_LOCAL_MACHINE=2, KEY_WOW64_64KEY=0x100, KEY_WOW64_32KEY=0x200, KEY_READ=0x20019)
        winreg.OpenKey.side_effect = open_key
        winreg.QueryValueEx.side_effect = lambda key, name: (key.location, 1)
        folder = support.SANDBOX / "Programs" / "ClarityNet"
        with mock.patch.dict(sys.modules, {"winreg": winreg}):
            places = {1: str(folder) + os.sep}             # the installer writes a trailing separator
            self.assertEqual(update.installed_for(folder), "user")
            places = {2: str(folder)}
            self.assertEqual(update.installed_for(folder), "all")
            places = {1: str(support.SANDBOX / "elsewhere")}           # an install somewhere else: this is a copy
            self.assertEqual(update.installed_for(folder), "")

    def test_one_file(self):
        pyz = support.SANDBOX / "claritynet.pyz"
        self.assertEqual(self.how("pyz", pyz)["how"], "pyz")
        with mock.patch.object(update.os, "access", return_value=False):
            self.assertEqual(self.how("pyz", pyz)["how"], "folder")

    def test_python_packages(self):
        prefix = support.SANDBOX / f"venv-{self.id()}"
        prefix.mkdir()
        package = prefix / "site-packages" / "claritynet"

        def how_with(**patches):
            with mock.patch.object(update.sys, "prefix", str(prefix)), mock.patch.object(update.sys, "base_prefix", "elsewhere"), \
                    mock.patch.object(update, "_editable", return_value=patches.get("editable", False)), \
                    mock.patch.object(update.util, "find_spec", return_value=None if patches.get("no_pip") else object()), \
                    mock.patch.object(update.os, "access", return_value=not patches.get("read_only")):
                return self.how("package", package)
        self.assertEqual(how_with()["how"], "pip")
        self.assertEqual(how_with(editable=True)["how"], "source")
        self.assertEqual(how_with(read_only=True)["how"], "managed")
        self.assertEqual(how_with(no_pip=True)["command"], "pip install -U claritynet")
        (prefix / "pipx_metadata.json").write_text("{}")
        self.assertEqual(how_with()["how"], "pip")                     # pipx with its shared pip: pip works
        self.assertEqual(how_with(no_pip=True)["command"], "pipx upgrade claritynet")
        (prefix / "uv-receipt.toml").write_text("")
        self.assertEqual(how_with()["command"], "uv tool upgrade claritynet")

    def test_externally_managed_system_python(self):
        stdlib = support.SANDBOX / f"stdlib-{self.id()}"
        stdlib.mkdir()
        (stdlib / "EXTERNALLY-MANAGED").write_text("")
        with mock.patch.object(update.sys, "prefix", "/usr"), mock.patch.object(update.sys, "base_prefix", "/usr"), \
                mock.patch.object(update, "_editable", return_value=False), mock.patch.object(update.sysconfig, "get_path", return_value=str(stdlib)):
            got = self.how("package", Path("/usr/lib/python3/dist-packages/claritynet"))
        self.assertEqual((got["how"], got["tool"]), ("managed", "your system's Python"))


class Fetch(unittest.TestCase):
    def test_only_github_over_https(self):
        for url, ok in (("https://github.com/lucidarasoft/clarity-net/releases/latest/download/x", True),
                        ("https://objects.githubusercontent.com/x", True), ("https://release-assets.githubusercontent.com/x", True),
                        ("http://github.com/x", False), ("https://github.com.evil.example/x", False), ("https://example.com/x", False)):
            self.assertEqual(update.allowed(url), ok, url)
        with self.assertRaises(urllib.error.URLError):
            update.fetch("https://example.com/claritynet-update.json", 10)

    def test_too_big_is_refused(self):
        with mock.patch.object(update, "_open", return_value=io.BytesIO(b"x" * 20)):
            with self.assertRaises(ValueError):
                update.fetch("https://github.com/x", 10)

    def test_network_problems_in_plain_words(self):
        import socket
        self.assertEqual(update.why(urllib.error.URLError(socket.gaierror())), "No internet connection")
        self.assertEqual(update.why(urllib.error.URLError(socket.timeout())), "GitHub didn't answer in time")
        busy = urllib.error.HTTPError("u", 503, "x", {}, io.BytesIO())
        self.addCleanup(busy.close)
        self.assertEqual(update.why(busy), "GitHub didn't answer (503)")


class Folder(Keys):
    """Each test gets its own data folder (the downloads, the cached manifest, pending.json)."""

    def setUp(self):
        super().setUp()
        self.data = support.SANDBOX / f"data-{self.id()}"
        self.data.mkdir(parents=True, exist_ok=True)
        for patch in (mock.patch.object(update, "cache_dir", return_value=self.data), mock.patch.object(update, "SHOW", 0),
                      mock.patch.object(update, "say")):                 # the terminal lines ("Update: ...")
            patch.start()
            self.addCleanup(patch.stop)
        self.store = Store(self.data / "devices.json")

    def updater(self, way="pyz", m=None, version="1.1.3", **options):
        with mock.patch.object(update, "how", return_value=update._way(way)), mock.patch.object(update, "__version__", version):
            up = update.Updater(self.store, **options)
        if m is not None:
            up.manifest = update.read_manifest(*signed(m))
        return up


class Check(Folder):
    def fake_fetch(self, *answers):
        replies = list(answers)

        def fetch(url, limit):
            reply = replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return reply
        return mock.patch.object(update, "fetch", side_effect=fetch)

    def test_a_newer_release_is_offered_and_cached(self):
        up = self.updater()
        with self.fake_fetch(*signed(manifest())), mock.patch.object(update, "__version__", "1.1.3"):
            self.assertTrue(up.check())
            latest = up.latest()
        self.assertEqual((latest["version"], latest["size"], latest["level"]), ("1.2.0", 3, "normal"))
        self.assertGreater(self.store.settings["update_checked"], 0)
        again = self.updater()                                         # a restart knows at once, from the cache
        self.assertEqual(again.manifest["version"], "1.2.0")

    def test_same_or_older_means_up_to_date(self):
        up = self.updater()
        with self.fake_fetch(*signed(manifest("1.1.3"))), mock.patch.object(update, "__version__", "1.1.3"):
            up.check()
            self.assertIsNone(up.latest())

    def test_no_update_file_yet_is_not_an_error(self):
        up = self.updater(m=manifest())
        with self.fake_fetch(urllib.error.HTTPError("u", 404, "Not Found", {}, io.BytesIO())):
            self.assertTrue(up.check())
        self.assertIsNone(up.manifest)
        self.assertIsNone(up.problem)

    def test_network_errors_show_after_three_tries_or_at_once_when_asked(self):
        import socket
        up = self.updater()
        offline = urllib.error.URLError(socket.gaierror())
        with self.fake_fetch(offline, offline, offline, offline):
            self.assertFalse(up.check())
            self.assertFalse(up.check())
            self.assertIsNone(up.problem)
            up.check()
            self.assertEqual(up.problem, {"kind": "check", "text": "No internet connection", "details": ""})
            up.problem = None
            up.check(manual=True)
            self.assertEqual(up.problem["kind"], "check")

    def test_an_unsigned_file_is_said_at_once(self):
        up = self.updater()
        raw, _ = signed(manifest())
        with self.fake_fetch(raw, signed(manifest(), seed=b"\x03" * 32)[1]):
            self.assertFalse(up.check())
        self.assertEqual(up.problem["kind"], "unsafe")
        self.assertIsNone(up.manifest)

    def test_no_checks_means_no_requests(self):
        up = self.updater(checks=False)
        up.store.settings["update_checked"] = 0

        class Stop(Exception):
            pass
        with mock.patch.object(update, "fetch", side_effect=AssertionError("a request was made")), \
                mock.patch.object(update, "_open", side_effect=AssertionError("a request was made")), \
                mock.patch.object(update, "limited", return_value=(None, "")), \
                mock.patch.object(up, "_first_wait", return_value=0), mock.patch.object(up._wake, "wait", side_effect=Stop):
            with self.assertRaises(Stop):
                up._loop()

    def test_the_daily_check_waits_for_its_time(self):
        up = self.updater()
        now = time.time()
        up.store.settings["update_checked"] = now - 3600
        self.assertAlmostEqual(up._first_wait(now), DAY - 3600, delta=1)
        up.store.settings["update_checked"] = now - 2 * DAY
        self.assertTrue(update.FIRST_CHECK[0] <= up._first_wait(now) <= update.FIRST_CHECK[1])


class FakeResponse(io.BytesIO):
    """A download answer that hands out a few bytes at a time."""

    def read(self, size=-1):
        return super().read(min(size, 2) if size and size > 0 else size)


class Download(Folder):
    def download(self, body, **m):
        up = self.updater(m=manifest(**m))
        with mock.patch.object(update, "_open", return_value=FakeResponse(body)) as opened:
            path = up.download()
        self.assertEqual(opened.call_args[0][0], f"{update.SOURCE}/download/v1.2.0/claritynet-1.2.0.pyz")
        return up, path

    def test_checked_download(self):
        up, path = self.download(b"pyz")
        self.assertEqual(path.read_bytes(), b"pyz")
        self.assertTrue(up.downloaded())
        self.assertIsNone(up.progress)

    def test_wrong_size_or_checksum_is_deleted(self):
        for body in (b"pyzz", b"py", b"zyp"):
            with self.assertRaises(update.UpdateError) as refused:
                self.download(body)
            self.assertEqual(refused.exception.kind, "unsafe")
            self.assertEqual(list((self.data / "updates").glob("claritynet-*")), [])

    def test_cancel_stops_and_deletes(self):
        up = self.updater(m=manifest())
        up._cancel.set()
        with mock.patch.object(update, "_open", return_value=FakeResponse(b"pyz")), self.assertRaises(update.Cancelled):
            up.download()
        self.assertEqual(list((self.data / "updates").iterdir()), [])

    def test_the_start_up_test_guards_the_install(self):
        up, path = self.download(b"pyz")
        with mock.patch.object(update, "run", return_value=(1, "Self-test failed: ImportError")), self.assertRaises(update.UpdateError) as failed:
            up.install(path)
        self.assertEqual((failed.exception.kind, failed.exception.details), ("test", "Self-test failed: ImportError"))
        self.assertFalse(up.switch_ready)
        stops = []
        up.on_install = lambda: stops.append(True)
        with mock.patch.object(update, "run", return_value=(0, "ok")) as ran:
            up.install(path, automatic=True)
        self.assertEqual(ran.call_args[0][0][1:], [str(path), "--self-test"])
        self.assertEqual(ran.call_args[1]["env"]["CLARITYNET_DATA"], str(self.data))   # it tests this run's devices.json (--data)
        self.assertEqual((up.status, up.switch_ready, stops), ("installing", True, [True]))
        self.assertEqual(self.store.settings["update_tries"], {"version": "1.2.0", "count": 1})

    def test_a_failed_download_is_shown_and_logged(self):
        up = self.updater(m=manifest())
        with mock.patch.object(update, "_open", return_value=FakeResponse(b"pyzz")):
            up._work()
        self.assertEqual((up.status, up.problem["kind"]), ("idle", "unsafe"))
        update.say.assert_called_with(f"Update failed: {up.problem['text']}", "WARN")

    def test_a_copy_that_cant_update_itself_refuses(self):
        up = self.updater("managed", m=manifest())
        with self.assertRaises(ScanError):
            up.act({"action": "install"})
        with self.assertRaises(ValueError):
            up.act({"action": "explode"})


class Switch(unittest.TestCase):
    ARGS = ["--port", "9000", "--update", "--no-browser"]

    def plan(self, way, here, **options):
        with mock.patch.object(update, "start_command", side_effect=lambda args: ["ClarityNet.exe", *args]):
            return update.switch_plan(way, Path("C:/data/updates/new"), self.ARGS, here=here, **options)

    def test_restart_keeps_the_arguments(self):
        self.assertEqual(update.restart_args(self.ARGS), ["--port", "9000", "--no-browser"])

    def test_windows_installer_runs_silently_then_starts_clarity_net(self):
        plan = self.plan("installer-user", ("frozen", Path("C:/Apps/ClarityNet/ClarityNet.exe")))
        self.assertIn("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOCANCEL /CURRENTUSER", plan["shell"])
        self.assertIn('start "" /wait "', plan["shell"])
        self.assertTrue(plan["shell"].endswith('& start "" "ClarityNet.exe" "--port" "9000" "--no-browser"'))
        self.assertIn("/ALLUSERS", self.plan("installer-all", ("frozen", Path("C:/P/ClarityNet.exe")))["shell"])
        quiet = self.plan("installer-user", ("frozen", Path("C:/P/ClarityNet.exe")), restart=False)
        self.assertNotIn("&", quiet["shell"])
        self.assertIsNone(quiet["start"])

    def test_one_file_is_swapped_in_one_rename(self):
        pyz = Path("/home/me/claritynet-1.0.0.pyz")
        plan = self.plan("pyz", ("pyz", pyz))
        self.assertEqual(plan["replace"], [str(pyz.with_name("claritynet-1.0.0.pyz.new")), str(pyz)])
        self.assertEqual(plan["exec"], update.SYSTEM != "Windows")      # Linux and macOS: the same process carries on

    def test_pip_installs_the_checked_wheel(self):
        package = Path(sys.prefix) / "site-packages" / "claritynet"
        plan = self.plan("pip", ("package", package))
        self.assertEqual(plan["run"][:7], [sys.executable, "-m", "pip", "install", "--no-deps", "--disable-pip-version-check", "--no-input"])
        self.assertEqual(plan["run"][-1], str(Path("C:/data/updates/new")))
        self.assertEqual(plan["keep"][0], str(package))                  # a copy of the old version, in case pip fails

    def helper(self, plan):
        return subprocess.run([sys.executable, "-I", "-c", update.HELPER, json.dumps(plan)], timeout=60).returncode

    def test_the_helper_puts_the_old_version_back_when_pip_fails(self):
        folder = support.SANDBOX / f"site-{self.id()}"
        package = folder / "claritynet"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text("old")
        (folder / "~laritynet").mkdir()                                  # what a failed pip leaves behind
        failing_pip = [sys.executable, "-c", "import pathlib, shutil, sys; shutil.rmtree(sys.argv[1]); sys.exit(3)", str(package)]
        log = folder / "install.log"
        code = self.helper({"wait": [], "keep": [str(package)], "keep_to": str(folder / "old"), "run": failing_pip,
                            "log": str(log), "start": None})
        self.assertEqual(code, 1)
        self.assertEqual((package / "__init__.py").read_text(), "old")
        self.assertFalse((folder / "~laritynet").exists())
        self.assertIn("Put the old version back", log.read_text())

    def test_the_helper_swaps_the_one_file(self):
        folder = support.SANDBOX / f"pyz-{self.id()}"
        folder.mkdir()
        (folder / "claritynet.pyz").write_bytes(b"old")
        (folder / "claritynet.pyz.new").write_bytes(b"new")
        code = self.helper({"wait": [], "replace": [str(folder / "claritynet.pyz.new"), str(folder / "claritynet.pyz")],
                            "log": str(folder / "install.log"), "start": None})
        self.assertEqual(code, 0)
        self.assertEqual((folder / "claritynet.pyz").read_bytes(), b"new")


class Pending(Folder):
    def note(self, **fields):
        folder = self.data / "updates"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "pending.json").write_text(json.dumps({"from": "1.1.3", "to": "1.2.0", "how": "pyz", "started": time.time(), **fields}))
        (folder / "install.log").write_text("ClarityNet 1.1.3 -> 1.2.0 (pyz)\nExit code 1\n")
        return folder / "pending.json"

    def test_success_is_said_once(self):
        path = self.note()
        with mock.patch.object(update, "how", return_value=update._way("pyz")), mock.patch.object(update, "__version__", "1.2.0"):
            up = update.Updater(self.store)
        self.assertEqual(self.store.settings["updated_to"], "1.2.0")
        self.assertIsNone(up.problem)
        self.assertFalse(path.exists())
        up.act({"action": "seen"})
        self.assertEqual(self.store.settings["updated_to"], "")

    def test_failure_keeps_the_old_version_and_says_why(self):
        self.note()
        up = self.updater()
        self.assertEqual(up.problem["kind"], "failed")
        self.assertIn("still runs and your data is safe", up.problem["text"])
        self.assertIn("Exit code 1", up.problem["details"])
        update.say.assert_called_with(up.problem["text"], "ERROR")

    def test_an_old_note_is_dropped(self):
        path = self.note(started=time.time() - 2 * DAY)
        up = self.updater()
        self.assertIsNone(up.problem)
        self.assertFalse(path.exists())

    def test_finish_keeps_a_copy_of_the_data(self):
        self.store.update("k", {"label": "NAS"})
        up = self.updater(m=manifest())
        up.file = self.data / "updates" / "new.pyz"
        up.file.parent.mkdir(parents=True, exist_ok=True)
        up.file.write_bytes(b"pyz")
        with mock.patch("claritynet.store.store_file", return_value=self.store.path), \
                mock.patch.object(update, "switch_plan", return_value={"replace": None, "run": None, "start": None, "shell": None,
                                                                        "exec": False, "log": up.log, "wait": []}), \
                mock.patch.object(update, "__version__", "1.1.3"):
            self.assertTrue(up.finish([], restart=False))
        backup = self.data / "updates" / "devices-before-1.2.0.json"
        self.assertEqual(backup.read_bytes(), self.store.path.read_bytes())
        self.assertFalse((self.data / "updates" / "pending.json").exists())    # nothing restarts: nothing to report later


class Choices(Folder):
    def test_later_follows_the_level(self):
        up = self.updater(m=manifest())
        now = time.time()
        up.later("tomorrow", now)
        self.assertEqual(self.store.settings["update_later"], {"version": "1.2.0", "until": round(now + DAY), "skip": False})
        self.assertIsNone(up.notice(up.latest()))
        up.later("skip", now)
        self.assertEqual(up.later_until(up.latest()), float("inf"))
        up.manifest["level"] = "critical"
        self.assertNotEqual(up.later_until(up.latest()), float("inf"))  # a skip never hides a security fix
        for choice in ("tomorrow", "skip", "never"):
            with self.assertRaises(ScanError):
                up.later(choice)
        up.later("1h", now)

    def test_one_notice_at_a_time(self):
        up = self.updater(m=manifest())
        self.store.settings["updates"] = False
        self.assertEqual(up.notice(up.latest()), "available")
        self.store.settings["updates"] = True
        self.assertIsNone(up.notice(up.latest()))                       # it installs by itself: nothing to ask
        with mock.patch.object(self.store, "limited_choice", return_value=True):
            self.assertEqual(up.notice(up.latest()), "limited")
        up.problem = {"kind": "failed", "text": "", "details": ""}
        self.assertEqual(up.notice(up.latest()), "failed")
        self.store.settings["updated_to"] = "1.2.0"
        self.assertEqual(up.notice(up.latest()), "updated")
        admin = self.updater("installer-all", m=manifest())
        admin.file = self.data / "setup.exe"
        admin.file.write_bytes(b"x")
        self.store.settings["updated_to"] = ""
        self.assertEqual(admin.notice(admin.latest()), "ready")

    def test_each_copy_keeps_its_own_rollout_slot(self):
        up = self.updater()
        slot = up.slot()
        self.assertTrue(0 <= slot <= DAY)
        self.assertEqual(self.updater().slot(), slot)                    # picked once, kept in devices.json
        self.store.settings["update_slot"] = "soon"                      # a hand-edited value is replaced
        self.assertIsInstance(up.slot(), int)

    def test_a_fix_inside_the_wait_replaces_the_bad_release(self):
        """1.2.0 out, then 1.2.1 six hours later: copies that waited never get 1.2.0, and wait for 1.2.1 itself."""
        up = self.updater(m=manifest("1.2.0", published=time.time() - 18 * update.HOUR))
        self.store.settings["update_slot"] = 0
        up.last_view = time.monotonic() - update.CALM - 5
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch.object(up, "begin") as begin:
            up.step()
            begin.assert_not_called()                                    # 1.2.0 is too new: nothing downloads
            up.manifest = update.read_manifest(*signed(manifest("1.2.1", published=time.time() - 12 * update.HOUR)))
            up.step(time.time() + 13 * update.HOUR)                      # 1.2.0 is a day old now, but 1.2.1 is the newest
            begin.assert_called_once_with(install=False)
        self.assertEqual(up.latest()["version"], "1.2.1")

    def test_limited_data_choice_wins_over_the_system(self):
        up = self.updater()
        up.system_limited = (True, "Windows")
        self.assertTrue(up.limited_now())
        with mock.patch.object(self.store, "limited_choice", return_value=False):
            self.assertFalse(up.limited_now())

    def test_state_for_the_page(self):
        up = self.updater("installer-all", m=manifest(level="important", reason="Fix"))
        state = up.state()
        self.assertEqual((state["how"], state["admin"], state["latest"]["level"], state["latest"]["reason"]), ("installer-all", True, "important", "Fix"))
        self.assertEqual(state["latest"]["size"], 5)
        json.dumps(state)                                               # the page gets it as JSON

    def test_a_step_installs_at_a_calm_moment(self):
        up = self.updater(m=manifest(published=time.time() - 2 * DAY))
        up.file = self.data / "new.pyz"
        up.file.write_bytes(b"x")
        up.last_view = time.monotonic() - update.CALM - 5
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch.object(up, "_automatic_install") as install, \
                mock.patch("builtins.print"):
            up.step()
        install.assert_called_once_with()
        up.last_view, up.ready_at = time.monotonic(), time.monotonic() - 3 * DAY       # the page never closes
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch("builtins.print"):
            up.step()
        self.assertIsNotNone(up.countdown_at)
        self.assertEqual(up.notice(up.latest()), "countdown")

    def test_the_countdown_ends_on_time_when_the_clock_is_changed(self):
        up = self.updater(m=manifest(published=time.time() - 5 * DAY))         # past any rollout slot, also an hour earlier
        up.file = self.data / "new.pyz"
        up.file.write_bytes(b"x")
        now, mono = time.time(), time.monotonic()
        up.last_view, up.ready_at = mono, mono - 3 * DAY                        # the page is open: a countdown first
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch.object(up, "_automatic_install") as install, \
                mock.patch("builtins.print"):
            up.step(now, mono)
            self.assertEqual(up.countdown_at, round(now + update.COUNTDOWN))
            up.last_view = mono + update.COUNTDOWN
            up.step(now - 3600, mono + update.COUNTDOWN - 1)                     # the clock went back an hour: not yet
            install.assert_not_called()
            up.step(now - 3600, mono + update.COUNTDOWN + 1)                     # 60 seconds later all the same
        install.assert_called_once_with()

    def test_security_fix_with_updates_off_alerts_once_a_day(self):
        up = self.updater(m=manifest(level="critical", reason="Fixes a security problem"))
        self.store.settings["updates"] = False
        with mock.patch.object(update, "desktop_notify") as alert, mock.patch.object(update, "limited", return_value=(None, "")), \
                mock.patch("builtins.print"):
            now = time.time()
            up.step(now)
            up.step(now + 60)
            up.step(now + DAY + 60)
        self.assertEqual(alert.call_count, 2)
        self.assertEqual(alert.call_args[0], ("ClarityNet 1.2.0 fixes a security problem", "Fixes a security problem"))


    def test_each_new_version_is_told_once_for_alerts(self):
        """#42: on_new (Scanner.new_version) hears of a version once, also after a restart."""
        up = self.updater(m=manifest())
        up.on_new = mock.Mock()
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch("builtins.print"):
            up.step()
            up.step()
            up._told = ""                                                       # as after a restart
            up.step()
        up.on_new.assert_called_once()
        self.assertEqual((up.on_new.call_args[0][0]["version"], self.store.settings["update_alerted"]), ("1.2.0", "1.2.0"))

def now_thread(target, args=(), daemon=None):
    """A Thread that runs its work at once when started (no waiting in tests)."""
    return mock.Mock(**{"start.side_effect": lambda: target(*args)})


class Servers(Folder):
    """#21: updates for Docker, Home Assistant, the Linux service and server mode."""

    def test_docker_shows_the_command_and_never_installs(self):
        up = self.updater(m=manifest())
        up.way = update._way("docker", *update.DOCKER[:1], "Docker", update.DOCKER[1])
        state = up.state()
        self.assertEqual((state["can"], state["command"], state["also"], state["checks"]),
                         (False, "docker compose pull && docker compose up -d", "docker pull ghcr.io/lucidarasoft/claritynet:1", True))
        for action in ("install", "download"):
            with self.assertRaisesRegex(ScanError, "can't update itself"):
                up.act({"action": action})
        self.assertEqual(up.notice(up.latest()), "available")
        with mock.patch.object(update, "limited", return_value=(None, "")):
            up.step()
            up.step()
        said = [c.args[0] for c in update.say.call_args_list if "available" in c.args[0]]
        self.assertEqual(said, ["Update: ClarityNet 1.2.0 is available. Using docker run? Pull the image, then start the container "
                                "again. With Docker Compose: docker compose pull && docker compose up -d"])   # once per version

    def test_home_assistant_never_checks(self):
        up = self.updater("home-assistant")
        with mock.patch.object(update, "fetch") as fetch, mock.patch.object(update.threading, "Thread") as thread:
            self.assertTrue(up.check(manual=True))
            up.start()
        fetch.assert_not_called()
        thread.assert_not_called()
        self.assertEqual((up.state()["checks"], up.state()["latest"], up.can()), (False, None, False))
        with self.assertRaisesRegex(ScanError, "can't update itself"):
            up.act({"action": "install"})

    def test_an_all_users_windows_install_on_a_server_shows_the_link(self):
        self.assertTrue(self.updater("installer-all", m=manifest()).can())
        self.assertFalse(self.updater("installer-all", m=manifest(), server=True).can())   # nobody may be there to approve it

    def test_server_mode_waits_for_the_night_in_server_time(self):
        up = self.updater(m=manifest(published=time.time() - 3 * DAY), server=True)
        up.file, up.last_view = self.data / "new.pyz", time.monotonic() - update.CALM - 5
        up.file.write_bytes(b"x")
        self.store.settings["update_slot"] = 0
        decided = []
        real = update.policy

        def watch(**state):
            decided.append(state)
            return real(**state)
        now = time.time()
        with mock.patch.object(update, "limited", return_value=(None, "")), mock.patch.object(update, "policy", watch), \
                mock.patch.object(up, "_automatic_install") as install:
            up.step(now)
        self.assertEqual((decided[0]["night"], decided[0]["hour"]), (True, time.localtime(now).tm_hour))
        self.assertEqual(install.called, 2 <= time.localtime(now).tm_hour < 5)

    @unittest.skipUnless(hasattr(time, "tzset"), "TZ needs time.tzset (Linux, macOS)")
    def test_the_night_follows_tz(self):
        """The night is the server's: 03:00 UTC is night with TZ=UTC, and 08:30 in Sri Lanka (TZ in compose.yaml)."""
        at = 1_790_000_000 - 1_790_000_000 % DAY + 3 * update.HOUR      # 03:00 UTC
        self.addCleanup(time.tzset)
        for zone, night in (("UTC0", True), ("IST-5:30", False)):       # POSIX TZ strings: no tz database needed
            up = self.updater(m=manifest(published=at - 3 * DAY), server=True)
            up.file, up.last_view = self.data / "new.pyz", time.monotonic() - update.CALM - 5
            up.file.write_bytes(b"x")
            self.store.settings["update_slot"] = 0
            with mock.patch.dict(os.environ, {"TZ": zone}), mock.patch.object(update, "limited", return_value=(None, "")), \
                    mock.patch.object(up, "_automatic_install") as install:
                time.tzset()
                up.step(at)
            self.assertEqual(install.called, night, zone)

    def service(self, version="1.1.3"):
        result = self.data / "result.json"
        patches = (mock.patch.object(update, "RESULT", result), mock.patch.object(update, "__version__", version))
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        up = self.updater("systemd", m=manifest())
        return up, result

    def test_the_service_asks_the_system_and_follows_its_answer(self):
        up, result = self.service()
        self.assertTrue(up.can() and up.downloaded())                    # the system's helper downloads
        with mock.patch.object(update.threading, "Thread", now_thread):
            up.act({"action": "install"})
        request = self.data / "updates" / "request"
        self.assertTrue(request.is_file())
        self.assertEqual(up.status, "installing")
        up.step(up.asked_at + 60)                                        # no answer yet: it waits
        self.assertEqual(up.status, "installing")
        result.write_text(json.dumps({"time": round(up.asked_at) + 30, "from": "1.1.3", "to": "1.2.0", "ok": False,
                                      "text": "pipx couldn't install the update. Nothing was changed."}), encoding="utf-8")
        with mock.patch.object(update, "limited", return_value=(None, "")):
            up.step(up.asked_at + 90)
        self.assertEqual((up.status, up.asked_at, up.problem["kind"]), ("idle", None, "failed"))
        self.assertEqual(up.problem["text"], "pipx couldn't install the update. Nothing was changed.")

    def test_the_service_says_when_the_system_never_answers(self):
        up, _ = self.service()
        up._ask_system()
        with mock.patch.object(update, "limited", return_value=(None, "")):
            up.step(up.asked_at + update.SYSTEM_WAIT + 1)
        self.assertEqual(up.status, "idle")
        self.assertIn("The system didn't install the update", up.problem["text"])
        self.assertIn("journalctl -u claritynet-update", up.problem["details"])

    def test_the_service_learns_what_its_helper_did_once(self):
        result = self.data / "result.json"
        with mock.patch.object(update, "RESULT", result):
            result.write_text(json.dumps({"time": round(time.time()), "from": "1.1.3", "to": "1.2.0", "ok": True}), encoding="utf-8")
            self.updater("systemd", version="1.2.0")
            self.assertEqual(self.store.settings["updated_to"], "1.2.0")
            self.store.set_update(updated_to="")                            # the page showed it
            self.updater("systemd", version="1.2.0")                         # a restart: not again
            self.assertEqual(self.store.settings["updated_to"], "")
        with mock.patch.object(update, "RESULT", result):
            result.write_text(json.dumps({"time": round(time.time()) + 1, "from": "1.1.3", "to": "1.2.0", "ok": False,
                                          "text": "ClarityNet 1.2.0 didn't start, so the version from before is back."}), encoding="utf-8")
            up = self.updater("systemd")
        self.assertEqual(up.problem["text"], "ClarityNet 1.2.0 didn't start, so the version from before is back.")

    def test_service_settings_are_read_without_trusting_the_file(self):
        good = self.data / "devices.json"
        good.write_text(json.dumps({"settings": {"updates": False, "update_slot": 7}}), encoding="utf-8")
        self.assertEqual(update.service_settings(str(good)), {"updates": False, "update_slot": 7})
        for text in ("[1]", "not json", '{"settings": 5}'):
            good.write_text(text, encoding="utf-8")
            self.assertEqual(update.service_settings(str(good)), {}, text)
        self.assertEqual(update.service_settings(str(self.data / "missing.json")), {})
        self.assertEqual(update.service_settings(str(self.data)), {})                # a folder, not a file
        if hasattr(os, "O_NOFOLLOW"):
            link = self.data / "link.json"
            target = self.data / "secret.json"
            target.write_text(json.dumps({"settings": {"updates": True}}), encoding="utf-8")
            link.symlink_to(target)
            self.assertEqual(update.service_settings(str(link)), {})             # a link is never followed

    def helper(self, kind="pyz", settings=None, request=False, test_code=0, started=(True, ""), pipx="/usr/bin/pipx"):
        """_service_update with a fake program, release and restart; the service's files in this test's folder."""
        program = self.data / "opt" / "claritynet.pyz"
        program.parent.mkdir(exist_ok=True)
        program.write_bytes(b"old")
        service = self.data / "service"
        (service / "updates").mkdir(parents=True, exist_ok=True)
        (service / "devices.json").write_text(json.dumps({"settings": settings or {}}), encoding="utf-8")
        if request:
            (service / "updates" / "request").write_text("1", encoding="utf-8")
        new = self.data / "claritynet-1.2.0.pyz"
        new.write_bytes(b"pyz")

        calls, self.at_restart = [], []

        def fake_check(this, manual=False):
            this.manifest = update.read_manifest(*signed(manifest(published=time.time() - 3 * DAY)))
            return True

        def fake_download(this):
            this.file = new
            return new
        patches = (mock.patch.object(update, "RESULT", self.data / "result.json"), mock.patch.object(update, "__version__", "1.1.3"),
                   mock.patch.object(update, "UPDATE_REQUEST", str(service / "updates" / "request")),
                   mock.patch.object(update, "SERVICE_DATA", str(service)),
                   mock.patch.object(update, "program", return_value=(kind, program)),
                   mock.patch.object(update.Updater, "check", fake_check), mock.patch.object(update.Updater, "download", fake_download),
                   mock.patch.object(update, "run", side_effect=lambda cmd, **kw: calls.append(cmd) or (test_code, "")),
                   mock.patch.object(update, "restart_service", side_effect=lambda backup, version: (
                       self.at_restart.append(json.loads((self.data / "result.json").read_text(encoding="utf-8"))), started)[1]),
                   mock.patch.object(update.shutil, "which", return_value=pipx),
                   mock.patch("claritynet.store.store_file", return_value=self.data / "helper-devices.json"))
        for patch in patches:
            patch.start()
        try:
            code = update._service_update(False)
        finally:
            for patch in reversed(patches):
                patch.stop()
        result = json.loads((self.data / "result.json").read_text(encoding="utf-8")) if (self.data / "result.json").is_file() else None
        return code, program.read_bytes(), result, calls

    def test_the_helper_installs_what_the_page_asked_for(self):
        code, program, result, calls = self.helper(request=True, settings={"updates": False})   # a click works with the switch off
        self.assertEqual((code, program, result["ok"], result["to"], result["from"]), (0, b"pyz", True, "1.2.0", "1.1.3"))
        self.assertTrue(result["request"] > 0)                           # this request is answered
        self.assertIn("--self-test", calls[0])                           # tested before anything changed
        self.assertEqual((self.data / "claritynet-before.pyz").read_bytes(), b"old")   # kept for a version that can't start
        self.assertEqual((self.at_restart[0]["ok"], self.at_restart[0]["to"]), (True, "1.2.0"))   # the new version reads it at start

    def test_the_night_run_follows_the_switch(self):
        code, program, result, _ = self.helper(settings={"updates": False, "update_slot": 0})
        self.assertEqual((code, program, result), (0, b"old", None))      # off: nothing done, nothing written
        with mock.patch.object(update.time, "localtime", return_value=time.struct_time((2026, 1, 1, 3, 0, 0, 3, 1, 0))):
            code, program, result, _ = self.helper(settings={"updates": True, "update_slot": 0})
        self.assertEqual((code, program, result["ok"]), (0, b"pyz", True))
        with mock.patch.object(update.time, "localtime", return_value=time.struct_time((2026, 1, 1, 14, 0, 0, 3, 1, 0))):
            (self.data / "result.json").unlink()
            code, program, result, _ = self.helper(settings={"updates": True, "update_slot": 0})
        self.assertEqual((program, result), (b"old", None))               # on, but not at night

    def test_the_helper_changes_nothing_when_the_test_fails(self):
        code, program, result, _ = self.helper(request=True, test_code=1)
        self.assertEqual((code, program, result["ok"]), (1, b"old", False))
        self.assertIn("start-up test", result["text"])

    def test_the_helper_uses_pipx_for_a_global_install(self):
        code, _, result, calls = self.helper("package", request=True)
        self.assertEqual(calls[-1], ["/usr/bin/pipx", "install", "--global", "--force", str(self.data / "claritynet-1.2.0.pyz")])
        self.assertTrue(result["ok"])
        code, _, result, _ = self.helper("package", request=True, pipx=None)
        self.assertEqual((code, result["ok"]), (1, False))
        self.assertIn("pipx isn't installed", result["text"])
        code, _, result, _ = self.helper("package", request=True, started=(False, "ClarityNet 1.2.0 didn't start."))
        self.assertEqual((code, result["ok"], result["text"]), (1, False, "ClarityNet 1.2.0 didn't start."))

    def test_a_version_that_cant_start_is_put_back(self):
        program = self.data / "claritynet.pyz"
        program.write_bytes(b"new")
        backup = self.data / "before.pyz"
        backup.write_bytes(b"old")
        answers = {"show": "ActiveState=activating\nNRestarts=2\n"}
        with mock.patch.object(update, "run", side_effect=lambda cmd, **kw: (0, answers["show"] if "show" in cmd else "")), \
                mock.patch.object(update.time, "sleep"), mock.patch.object(update, "program", return_value=("pyz", program)):
            ok, text = update.restart_service(backup, "1.2.0")
            self.assertEqual((ok, program.read_bytes()), (False, b"old"))
            self.assertEqual(text, "ClarityNet 1.2.0 didn't start, so the version from before is back.")
            answers["show"] = "ActiveState=active\nNRestarts=0\n"
            self.assertEqual(update.restart_service(None, "1.2.0"), (True, ""))


class SelfTest(unittest.TestCase):
    def test_this_version_passes(self):
        with mock.patch("builtins.print") as said:
            self.assertEqual(update.self_test(), 0)
        said.assert_called_with("ok")


class Demo(unittest.TestCase):
    def test_the_demo_offers_a_made_up_update(self):
        up = update.Updater(Store(None), demo=True)
        self.assertEqual(up.latest()["version"], "1.2.0")
        self.assertTrue(up.can())


if __name__ == "__main__":
    unittest.main()
