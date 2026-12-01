# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""tools/: the version (MAJOR.MINOR in the code, PATCH from the git tags, a build ID), the one-file build
and the Windows installer's helpers."""

import contextlib
import io
import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import support
import claritynet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "installer"))

import build_pyz  # noqa: E402  (needs the paths above)
import make_installer  # noqa: E402
import version  # noqa: E402

INIT_TEXT = '"""ClarityNet."""\n\n__version__ = "{}"  # note\n__build__ = ""  # note\n__author__ = "Oshan Pitigala"\n'


class Version(unittest.TestCase):
    def copy_of_init(self, value="1.4.dev0"):
        path = support.SANDBOX / f"init-{self.id()}.py"
        path.write_text(INIT_TEXT.format(value), encoding="utf-8")
        return path

    def test_the_code_holds_major_minor_and_no_build(self):
        self.assertEqual(version.read_version(), claritynet.__version__)
        self.assertRegex(claritynet.__version__, r"^\d+\.\d+\.dev0$")
        self.assertEqual(claritynet.__build__, "")
        self.assertEqual(claritynet.version_text(), claritynet.__version__)

    def test_patch_counts_up_and_starts_again_at_zero(self):
        tags = ["v1.3.9", "v1.4.0", "v1.4.1", "v1.4.2", "v2.0.0"]
        self.assertEqual(version.next_version("1.4.dev0", tags), "1.4.3")
        self.assertEqual(version.next_version("1.5.dev0", tags), "1.5.0")           # MINOR raised
        self.assertEqual(version.next_version("2.1.dev0", tags), "2.1.0")
        self.assertEqual(version.next_version("3.0.dev0", tags), "3.0.0")           # MAJOR raised
        self.assertEqual(version.next_version("1.0.dev0", []), "1.0.0")             # the first release
        self.assertEqual(version.next_version("1.4.dev0", ["v1.4.10", "v1.4.9"]), "1.4.11")   # numbers, not text

    def test_a_rerun_keeps_its_version(self):
        self.assertEqual(version.next_version("1.4.dev0", ["v1.4.0", "v1.4.1", "v1.4.2"], ["v1.4.1"]), "1.4.1")

    def test_other_tags_are_ignored(self):
        tags = ["v1.4.0", "v1.4.1-beta", "v1.4", "1.4.7", "v1.4.x", "release-9"]
        self.assertEqual(version.next_version("1.4.dev0", tags, ["nightly"]), "1.4.1")

    def test_the_code_must_hold_a_dev_version(self):
        for source in ("1.4.2", "1.4", "1.4.dev1"):
            with self.assertRaises(SystemExit, msg=source):
                version.next_version(source, [])

    def test_build_id(self):
        now = datetime(2026, 11, 16, 2, 31, 59, tzinfo=timezone.utc)
        self.assertEqual(version.build_id(57, 1, now), "261116-0231-run57.1")
        self.assertRegex(version.build_id(3, 2), r"^\d{6}-\d{4}-run3\.2$")

    def test_stamp_keeps_the_rest_and_happens_once(self):
        path = self.copy_of_init()
        version.stamp("1.4.3", "261116-0231-run57.1", path)
        self.assertEqual(path.read_text(encoding="utf-8"),
                         '"""ClarityNet."""\n\n__version__ = "1.4.3"  # note\n__build__ = "261116-0231-run57.1"  # note\n'
                         '__author__ = "Oshan Pitigala"\n')
        with self.assertRaises(SystemExit):
            version.stamp("1.4.4", "x", path)

    def test_missing_version_line(self):
        path = support.SANDBOX / f"init-{self.id()}.py"
        path.write_text("VERSION = 1\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            version.read_version(path)


@unittest.skipUnless(shutil.which("git"), "needs git")
class ReleaseWithGit(unittest.TestCase):
    """--release on a throw-away repository: the tags decide PATCH, a tagged commit keeps its version."""

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", *args],
                       cwd=self.repo, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def setUp(self):
        self.repo = support.SANDBOX / f"repo-{self.id()}"
        self.init = self.repo / "src" / "claritynet" / "__init__.py"
        self.init.parent.mkdir(parents=True)
        self.init.write_text(INIT_TEXT.format("1.0.dev0"), encoding="utf-8")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "first")
        for tag in ("v1.0.0", "v1.0.1", "v0.9.5"):
            self.git("tag", tag)
        (self.repo / "change.txt").write_text("a fix\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "a fix")

    def release(self, attempt=1):
        with mock.patch.object(version, "INIT", self.init), contextlib.redirect_stdout(io.StringIO()) as out:
            version.main(["--release", "--run", "8", "--attempt", str(attempt)])
        found = dict(line.split("=", 1) for line in out.getvalue().split())
        self.assertEqual(found["version"], version.read_version(self.init))
        self.assertRegex(found["build"], rf"^\d{{6}}-\d{{4}}-run8\.{attempt}$")
        return found

    def test_next_patch_then_rerun_keeps_it(self):
        self.assertEqual(self.release()["version"], "1.0.2")
        self.git("tag", "v1.0.2")                                           # what the release made
        self.init.write_text(INIT_TEXT.format("1.0.dev0"), encoding="utf-8")  # a fresh checkout for the re-run
        self.assertEqual(self.release(attempt=2)["version"], "1.0.2")

    def test_release_needs_a_run_number(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            version.main(["--release"])

    def test_a_later_job_takes_the_release_build_id(self):
        self.git("tag", "v1.0.2")                                           # made by the release job
        with mock.patch.object(version, "INIT", self.init), contextlib.redirect_stdout(io.StringIO()) as out:
            version.main(["--release", "--build", "261116-0231-run8.1"])
        self.assertEqual(out.getvalue().split(), ["version=1.0.2", "build=261116-0231-run8.1"])
        self.assertEqual(version.read_field(version.BUILD_LINE, self.init), "261116-0231-run8.1")
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            version.main(["--release", "--build", "soon"])


class WindowsInstaller(unittest.TestCase):
    def test_four_numbers_for_windows(self):
        self.assertEqual(make_installer.windows_numbers("1.0.3"), (1, 0, 3, 0))
        self.assertEqual(make_installer.windows_numbers("1.4.dev0"), (1, 4, 0, 0))     # a source checkout

    def test_version_details_of_the_program(self):
        text = make_installer.version_info("1.0.3", "1.0.3 (build 261116-0231-run57.1)")
        self.assertIn("filevers=(1, 0, 3, 0)", text)
        self.assertIn('StringStruct("ProductVersion", "1.0.3 (build 261116-0231-run57.1)")', text)

    def test_files_it_needs_are_there(self):
        script = (ROOT / "tools" / "installer" / "claritynet.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequiredOverridesAllowed=dialog", script)           # works without an administrator
        self.assertIn("Check: IsAdminInstallMode", script)                          # the firewall rule needs one
        self.assertIn('DestName: "LICENSE.txt"', script)                             # Apache 2.0: copies carry the license
        self.assertIn('DestName: "NOTICE.txt"', script)
        icon = (ROOT / "src" / "claritynet" / "web" / "claritynet.ico").read_bytes()
        self.assertEqual(icon[:4], b"\x00\x00\x01\x00")                         # a Windows icon file


class OneFileBuild(unittest.TestCase):
    def test_release_build_carries_version_and_build_id(self):
        """The CI flow on a copy of the project: stamp, build, and run the file."""
        project = support.SANDBOX / f"project-{self.id()}"
        shutil.copytree(ROOT / "src" / "claritynet", project / "src" / "claritynet",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("LICENSE", "NOTICE"):
            shutil.copy2(ROOT / name, project / name)
        init = project / "src" / "claritynet" / "__init__.py"
        version.stamp("1.0.42", "261116-0231-run57.1", init)
        with mock.patch.object(build_pyz, "ROOT", project), mock.patch.object(version, "INIT", init):
            built = build_pyz.build(project / "dist")
        self.assertEqual(built.name, "claritynet-1.0.42.pyz")
        shown = subprocess.run([sys.executable, str(built), "--version"], capture_output=True, text=True, timeout=30)
        self.assertEqual(shown.stdout.strip(), "ClarityNet 1.0.42 (build 261116-0231-run57.1)")


if __name__ == "__main__":
    unittest.main()
