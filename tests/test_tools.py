# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""tools/: the version (MAJOR.MINOR in the code, PATCH from the git tags, a build ID), the one-file build
and the Windows installer's helpers."""

import contextlib
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import support
import claritynet
from claritynet import ed25519, update

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tools" / "installer"))

import build_pyz  # noqa: E402  (needs the paths above)
import launch  # noqa: E402
import make_installer  # noqa: E402
import sign_update  # noqa: E402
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

    def test_notes_inside_the_build_are_the_signed_file_lines(self):
        # Release notes of this version (Settings > About): the same lines and groups as claritynet-update.json.
        path = support.SANDBOX / f"notes-{self.id()}.json"
        version.write_notes("Intro\n### Alerts\n- Health check at `/healthz` in {version}\nCloses #3\nUpdate: normal", "1.4.0", path)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")),
                         {"version": "1.4.0", "notes": ["Health check at `/healthz` in 1.4.0"],
                          "sections": [{"title": "Alerts", "notes": ["Health check at `/healthz` in 1.4.0"]}]})

    def test_notes_without_a_release_use_the_code_version(self):
        body, out = support.SANDBOX / f"body-{self.id()}.md", support.SANDBOX / f"notes-{self.id()}.json"
        body.write_text("\ufeff- One change\n", encoding="utf-8")         # a byte order mark from PowerShell is skipped
        with mock.patch.object(version, "NOTES", out), mock.patch.object(version, "read_version", return_value="1.4.dev0"):
            version.main(["--notes", str(body)])
        self.assertEqual(json.loads(out.read_text(encoding="utf-8")), {"version": "1.4.dev0", "notes": ["One change"], "sections": []})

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

    def test_the_claritynet_command(self):
        """bin\\claritynet.cmd on the PATH: it waits for ClarityNet.exe (output before the next prompt, its exit code,
        keys to it) and calls it straight, so a pipe or a file gets its output (start /wait drops them); the server step runs as the person who started the installer, not as the administrator who approved."""
        script = (ROOT / "tools" / "installer" / "claritynet.iss").read_text(encoding="utf-8")
        self.assertIn('Source: "claritynet.cmd"; DestDir: "{app}\\bin"', script)
        self.assertIn("ChangesEnvironment=yes", script)
        self.assertIn("AddToPath();", script)
        self.assertIn("RemoveFromPath();", script)
        self.assertIn("ExecAsOriginalUser(ExpandConstant('{app}\\ClarityNet.exe'), '--service on'", script)
        self.assertNotIn("ShellExec('runas', ExpandConstant('{app}\\ClarityNet.exe')", script)
        cmd = (ROOT / "tools" / "installer" / "claritynet.cmd").read_bytes().decode("utf-8")
        self.assertIn('\r\n@"%~dp0..\\ClarityNet.exe" %*\r\n@exit /b %errorlevel%\r\n', cmd)
        self.assertNotIn("start", cmd.split("\r\n")[-3])

    @mock.patch.object(launch, "redirected", return_value=None)          # no pipe or file (msvcrt is Windows only)
    def test_the_app_writes_to_the_terminal_that_started_it(self, _):
        import ctypes
        windll = mock.Mock()
        windll.kernel32.AttachConsole.return_value = 0                     # Start menu, installer, task, tray: silent
        with mock.patch.object(ctypes, "windll", windll, create=True), mock.patch("builtins.open") as opened:
            launch.use_console()
        opened.assert_not_called()
        windll.kernel32.AttachConsole.return_value = 1
        with mock.patch.object(ctypes, "windll", windll, create=True), mock.patch("builtins.open") as opened, \
                mock.patch.object(sys, "stdout"), mock.patch.object(sys, "stderr"), mock.patch.object(sys, "stdin"):
            launch.use_console()
            self.assertIs(sys.stdin, opened.return_value)
        windll.kernel32.AttachConsole.assert_called_with(-1)              # ATTACH_PARENT_PROCESS
        self.assertEqual([c.args[:2] for c in opened.call_args_list], [("CONIN$", "r"), ("CONOUT$", "w"), ("CONOUT$", "w")])

    @unittest.skipUnless(sys.platform == "win32" and Path(sys.executable).with_name("pythonw.exe").is_file(), "Windows")
    def test_output_reaches_a_pipe_or_a_file(self):
        """`claritynet --version | more` or `> out.txt`: a program with no console of its own (pythonw.exe here, like
        ClarityNet.exe) writes to the pipe or the file, not only to a terminal."""
        code = (f"import sys; sys.path.insert(0, {str(ROOT / 'tools' / 'installer')!r}); import launch; "
                "launch.use_console(); print('ClarityNet 1.1'); print('to stderr', file=sys.stderr)")
        cmd = [str(Path(sys.executable).with_name("pythonw.exe")), "-I", "-c", code]
        piped = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((piped.stdout.strip(), piped.stderr.strip()), (b"ClarityNet 1.1", b"to stderr"))
        name = support.SANDBOX / f"{self.id()}.txt"
        with open(name, "wb") as file:
            subprocess.run(cmd, stdout=file, stderr=subprocess.DEVNULL, timeout=60)
        self.assertEqual(name.read_bytes().strip(), b"ClarityNet 1.1")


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
        (project / "src" / "claritynet" / "_update_test.py").write_text("SOURCE = 'x'", encoding="utf-8")   # a test build's: never shipped
        with mock.patch.object(build_pyz, "ROOT", project), mock.patch.object(version, "INIT", init):
            built = build_pyz.build(project / "dist")
        self.assertEqual(built.name, "claritynet-1.0.42.pyz")
        self.assertEqual((project / "dist" / "claritynet.pyz").read_bytes(), built.read_bytes())     # the stable name
        with zipfile.ZipFile(built) as archive:
            self.assertNotIn("claritynet/_update_test.py", archive.namelist())
        shown = subprocess.run([sys.executable, str(built), "--version"], capture_output=True, text=True, timeout=30)
        self.assertEqual(shown.stdout.strip(), "ClarityNet 1.0.42 (build 261116-0231-run57.1)")
        tested = subprocess.run([sys.executable, str(built), "--self-test"], capture_output=True, text=True, timeout=60)
        self.assertEqual((tested.returncode, tested.stdout.strip()), (0, "ok"))



class SignUpdate(unittest.TestCase):
    """tools/sign_update.py: the manifest every copy reads, from the release files and the pull request body."""

    def dist(self, version="1.2.0"):
        folder = support.SANDBOX / f"dist-{self.id()}"
        folder.mkdir(exist_ok=True)
        for pattern, body in zip(sign_update.FILES.values(), (b"setup", b"pyz", b"wheel")):
            (folder / pattern.format(version)).write_bytes(body)
        return folder

    def test_levels_from_the_pull_request(self):
        self.assertEqual(sign_update.level_of("- A fix (#3)\n\nCloses #3"), ("normal", ""))
        self.assertEqual(sign_update.level_of("Update: important - Fixes wrong times.\n- x"), ("important", "Fixes wrong times."))
        self.assertEqual(sign_update.level_of("update: CRITICAL: Security fix"), ("critical", "Security fix"))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(sign_update.level_of("Update: loud - x"), ("normal", ""))

    def test_notes_are_the_list_lines_without_closes_or_update(self):
        body = "## ClarityNet {version}\n- Updates install by themselves (#16)\n* Later menu (#19)\n\nUpdate: important - x\nCloses #16\nFixes #19"
        self.assertEqual(sign_update.notes_of(body, "1.2.0"), ["Updates install by themselves (#16)", "Later menu (#19)"])
        self.assertEqual(sign_update.notes_of("A plain line\nCloses #2", "1.2.0"), ["A plain line"])
        template = (ROOT / ".github" / "pull_request_template.md").read_text(encoding="utf-8")     # the form contributors fill in
        self.assertEqual(sign_update.notes_of(template, "1.2.0"), ["<what changed for people, in simple words, with commands in `backticks`>"])
        self.assertEqual(sign_update.level_of(template), ("normal", ""))

    def test_groups_only_from_the_headings_of_the_notes(self):
        # A large release groups its lines under its "###" headings; a small one with no heading is one plain list.
        body = ("Intro line\n- Before any heading\n## ClarityNet {version}\n### Server mode\n- One\n* Two (#7)\n\n"
                "### Empty\n### Alerts\n- Three\nCloses #3\n### Checklist\n- [ ] Tests\n<!-- ### Hidden\n- no -->")
        self.assertEqual(sign_update.sections_of(body, "1.2.0"), [
            {"title": "", "notes": ["Before any heading"]}, {"title": "Server mode", "notes": ["One", "Two (#7)"]},
            {"title": "Alerts", "notes": ["Three"]}])
        self.assertEqual([line for group in sign_update.sections_of(body, "1.2.0") for line in group["notes"]],
                         sign_update.notes_of(body, "1.2.0"))                    # the same lines as the flat list
        self.assertEqual(sign_update.sections_of("- One fix\n- Another\nCloses #4", "1.2.0"), [])     # no heading made up
        many = "### A\n" + "".join(f"- Line {n}\n" for n in range(30)) + "### B\n" + "".join(f"- More {n}\n" for n in range(30))
        self.assertEqual(sum(len(group["notes"]) for group in sign_update.sections_of(many, "1.2.0")), 40)

    def test_manifest_verifies_and_carries_levels_forward(self):
        folder = self.dist()
        previous = {"needed": [{"below": "1.1.4", "level": "critical", "reason": "Old fix"}, {"below": "9.0.0", "level": "critical"}]}
        built = sign_update.build(folder, "1.2.0", "261208-1012-run61.1", "Update: important - Times\n- One", previous, now=1000)
        self.assertEqual(built["needed"], [{"below": "1.1.4", "level": "critical", "reason": "Old fix"},
                                           {"below": "1.2.0", "level": "important", "reason": "Times"}])
        self.assertEqual(built["files"]["pyz"], {"name": "claritynet-1.2.0.pyz", "size": 3, "sha256": hashlib.sha256(b"pyz").hexdigest()})
        seed = bytes(range(32))
        data, sig = sign_update.signed(built, seed)
        public = ed25519.public_key(seed)
        with mock.patch.object(update, "KEYS", {hashlib.sha256(public).hexdigest()[:16]: public.hex()}):
            read = update.read_manifest(data, sig)
        self.assertEqual((read["version"], read["level"], read["notes"]), ("1.2.0", "important", ["One"]))

    def test_a_missing_file_stops_the_release(self):
        folder = self.dist()
        (folder / "ClarityNet-Setup-1.2.0.exe").unlink()
        with self.assertRaises(SystemExit):
            sign_update.build(folder, "1.2.0", "b", "")

    def test_main_needs_the_key(self):
        folder = self.dist()
        body = folder / "body.md"
        body.write_text("- One", encoding="utf-8")
        argv = ["--dist", str(folder), "--version", "1.2.0", "--build", "b", "--body-file", str(body)]
        with mock.patch.dict(sign_update.os.environ, {"UPDATE_SIGNING_KEY": ""}), self.assertRaises(SystemExit):
            sign_update.main(argv)
        with mock.patch.dict(sign_update.os.environ, {"UPDATE_SIGNING_KEY": bytes(range(32)).hex()}), contextlib.redirect_stdout(io.StringIO()):
            sign_update.main(argv)
        self.assertTrue((folder / "claritynet-update.json.sig").is_file())


class TestBuilds(unittest.TestCase):
    def test_test_update_source_is_never_shipped(self):
        text = make_installer.test_update_text("http://127.0.0.1:8800/releases", bytes(range(32)).hex())
        self.assertIn("SOURCE = 'http://127.0.0.1:8800/releases'", text)
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()     # (no git in the CI containers)
        self.assertIn("src/claritynet/_update_test.py", ignored)
        self.assertFalse((ROOT / "src" / "claritynet" / "_update_test.py").exists())


class DockerImage(unittest.TestCase):
    """Dockerfile, compose.yaml and the release job, read as text: CI has no Docker in the unit tests, and the
    release job builds and tests the real image (release.yml, "docker")."""
    DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    COMPOSE = (ROOT / "compose.yaml").read_text(encoding="utf-8")

    def lines(self, start):
        return [line.strip() for line in self.DOCKERFILE.splitlines() if line.startswith(start)]

    def test_the_image_runs_the_server_from_the_release_wheel(self):
        text = self.DOCKERFILE
        self.assertIn("pip install --no-cache-dir --no-deps --no-index /wheels/claritynet-${VERSION:-*}-py3-none-any.whl", text)
        self.assertIn("claritynet.__version__ != sys.argv[1]", text)                # the wheel is that release's
        self.assertIn("CLARITYNET_INSTALL=docker", text)                           # update.how(): never installs here
        self.assertIn("CLARITYNET_DATA=/data", text)                               # also for docker exec --set-password
        self.assertEqual(self.lines("VOLUME"), ["VOLUME /data"])
        self.assertEqual(self.lines("ENTRYPOINT"), ['ENTRYPOINT ["claritynet"]'])
        self.assertEqual(self.lines("CMD"), ['CMD ["--server", "--data", "/data"]'])
        self.assertIn('claritynet = "claritynet.cli:main"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        for label in ("source=\"https://github.com/lucidarasoft/clarity-net\"", "licenses=\"Apache-2.0\"", "version=\"${VERSION}\""):
            self.assertIn("org.opencontainers.image." + label, text)
        self.assertTrue(text.startswith("# ClarityNet by LucidaraSoft (https://lucidarasoft.com)\n# Author: Oshan Pitigala\n"))

    def health_command(self):
        line = next(line for line in self.DOCKERFILE.splitlines() if line.strip().startswith("CMD [\"python\""))
        command = json.loads(line.strip()[4:])
        self.assertEqual(command[:2], ["python", "-c"])                         # the image has no curl
        return command[2]

    def test_health_check_calls_healthz_with_python_only(self):
        self.assertIn("HEALTHCHECK", self.DOCKERFILE)
        code = self.health_command()
        answers = {}

        class Health(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                answers["path"] = self.path
                self.send_response(answers["status"])
                self.end_headers()

            def log_message(self, *args):
                pass
        with http.server.HTTPServer(("127.0.0.1", 0), Health) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            env = dict(os.environ, CLARITYNET_PORT=str(server.server_address[1]), HTTP_PROXY="http://127.0.0.1:9")
            for status, code_wanted in ((200, 0), (503, 1)):
                answers["status"] = status
                done = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, timeout=30)
                self.assertEqual(done.returncode, code_wanted, done.stderr)
            server.shutdown()
        self.assertEqual(answers["path"], "/healthz")

    def test_compose_runs_with_least_privilege_on_the_host_network(self):
        for line in ("image: ghcr.io/lucidarasoft/claritynet:1", "network_mode: host", "restart: unless-stopped",
                     "- ./claritynet:/data", "cap_drop: [ALL]", "cap_add: [NET_RAW, NET_BIND_SERVICE]",
                     "security_opt: [no-new-privileges:true]", "read_only: true", "tmpfs: [/tmp]", "container_name: claritynet"):
            self.assertIn(line, self.COMPOSE)
        self.assertNotIn("privileged", self.COMPOSE)

    def test_the_guide_shows_this_compose_file(self):
        body = self.COMPOSE[self.COMPOSE.index("services:"):]
        self.assertIn("```yaml\n" + body + "```", (ROOT / "docs" / "server.md").read_text(encoding="utf-8"))

    def test_only_the_wheel_goes_into_the_build(self):
        rules = [line for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
        self.assertEqual(rules, ["*", "!dist/claritynet-*-py3-none-any.whl"])

    def test_release_job_builds_tests_signs_and_verifies(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        job = text[text.index("\n  docker:"):]
        self.assertIn("needs: [github-release, publish]", job)                    # a failed image never holds up the release
        self.assertIn('gh release download "v$VERSION" -D dist -p "claritynet-$VERSION-py3-none-any.whl"', job)
        self.assertIn("platforms: linux/amd64,linux/arm64,linux/arm/v7", job)
        for part in ("pattern={{version}}", "pattern={{major}}.{{minor}}", "pattern={{major}}", "latest=true",
                     "sbom: true", "provenance: mode=max", "id-token: write", "packages: write",
                     '[ "$size" -lt 80000000 ]', "cosign sign --yes", "cosign verify",
                     "--certificate-oidc-issuer https://token.actions.githubusercontent.com"):
            self.assertIn(part, job)


class NotesInsideTheBuild(unittest.TestCase):
    """What's new in this version: both jobs that build the program put the merged pull request's notes inside."""

    def test_every_build_job_writes_the_notes(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        for name, end in (("github-release", "windows-installer"), ("windows-installer", "publish")):
            job = text[text.index(f"\n  {name}:"):text.index(f"\n  {end}:")]
            self.assertIn("pull-requests: read", job)
            self.assertIn('--notes "$RUNNER_TEMP/body.md"', job)
            self.assertLess(job.index("--notes"), job.index("make_installer.py" if name == "windows-installer" else "python -m build"))
        self.assertIn("src/claritynet/web/release-notes.json", (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines())


class HomeAssistantAddon(unittest.TestCase):
    """#49: the add-on (ha-addon/), read as text: Home Assistant itself is not in CI. The release job publishes it with
    the release's version, after the image."""
    ADDON = ROOT / "ha-addon"
    CONFIG = (ADDON / "claritynet" / "config.yaml").read_text(encoding="utf-8")

    def test_config_uses_the_image_the_host_network_and_the_panel(self):
        from claritynet import cli
        from claritynet.actions import DEFAULT_PORT
        for line in ("slug: claritynet", "image: ghcr.io/lucidarasoft/claritynet", "host_network: true", "ingress: true",
                     f"ingress_port: {DEFAULT_PORT}", "panel_icon: mdi:radar", "panel_title: ClarityNet",
                     "  CLARITYNET_INSTALL: home-assistant", "init: false", "  - NET_RAW", "  - aarch64", "  - amd64"):
            self.assertIn(line + "\n", self.CONFIG)
        schema = self.CONFIG[self.CONFIG.index("schema:"):]
        self.assertEqual(re.findall(r"^  (\w+):", schema, re.M), list(cli.ADDON_OPTIONS))       # every option is read
        translated = (self.ADDON / "claritynet" / "translations" / "en.yaml").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"^  (\w+):", translated, re.M), list(cli.ADDON_OPTIONS))
        self.assertIn("name: ", (self.ADDON / "repository.yaml").read_text(encoding="utf-8"))
        self.assertEqual((self.ADDON / "claritynet" / "icon.png").read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

    def test_release_job_publishes_it_after_the_image(self):
        text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        job = text[text.index("\n  docker:"):]
        self.assertIn("contents: write", job)
        self.assertLess(job.index("cosign verify"), job.index("HEAD:home-assistant"))
        self.assertLess(job.index("Check that anyone can download the image"), job.index("HEAD:home-assistant"))   # never a private image
        self.assertIn('sed -i "s/^version: .*/version: \\"$VERSION\\"/"', job)
        self.assertIn('version: "0.0.0"', self.CONFIG)                               # the job's sed finds this line


DOC_FILES = [ROOT / "README.md", ROOT / "SECURITY.md", ROOT / "CONTRIBUTING.md", ROOT / "CODE_OF_CONDUCT.md",
             ROOT / "ha-addon" / "claritynet" / "DOCS.md", *sorted((ROOT / "docs").glob("*.md"))]
LINK = re.compile(r'\]\(([^)\s]+)\)|(?:href|src)="([^"]+)"')
OWN = re.compile(r"https://(?:github\.com/lucidarasoft/clarity-net/blob/main/|raw\.githubusercontent\.com/lucidarasoft/clarity-net/main/)(.+)")
FENCE = re.compile(r"```.*?```", re.S)


def anchors(path):
    """The anchors GitHub makes for a Markdown file's headings (lower case, punctuation dropped, spaces to "-")."""
    found = set()
    for title in re.findall(r"^#{1,6} (.+)$|<h\d[^>]*>([^<]+)</h\d>", FENCE.sub("", path.read_text(encoding="utf-8")), re.M):
        found.add(re.sub(r"[^\w\- ]", "", "".join(title).strip().lower()).replace(" ", "-"))
    return found


class Docs(unittest.TestCase):
    def test_no_em_dashes(self):
        self.assertIn(ROOT / "docs" / "server.md", DOC_FILES)
        for path in DOC_FILES:
            self.assertNotIn("\u2014", path.read_text(encoding="utf-8"), path.name)

    def test_links_and_anchors_exist(self):
        """Relative links, links to this repository's main branch (README on PyPI needs them whole) and their
        #anchors point to files and headings that exist."""
        for path in DOC_FILES:
            for match in LINK.finditer(FENCE.sub("", path.read_text(encoding="utf-8"))):
                url = match.group(1) or match.group(2)
                target, _, anchor = url.partition("#")
                own = OWN.match(target)
                if url.startswith("https://github.com/lucidarasoft/clarity-net#"):
                    continue                                       # the Home Assistant add-on store's branch, not an anchor
                if not own and (target.startswith(("http:", "https:", "mailto:"))):
                    continue
                linked = ROOT / own.group(1) if own else (path.parent / target if target else path)
                self.assertTrue(linked.exists(), f"{path.name}: {url}")
                if anchor and linked.suffix == ".md":
                    self.assertIn(anchor, anchors(linked), f"{path.name}: {url}")


if __name__ == "__main__":
    unittest.main()
