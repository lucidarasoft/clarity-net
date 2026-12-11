# Contributing to ClarityNet

Thank you for helping. ClarityNet uses only the Python standard library (3.8 or newer): please keep it that way.

## Run and test

```
python run.py --demo                     # made-up devices, safe for UI work
python run.py                            # a real scan of this network
python -m unittest discover -s tests     # the tests (no network, no real user data)
python tools/build_pyz.py                # makes dist/claritynet-<version>.pyz
python -m build                          # makes the PyPI package in dist/ (needs: pip install build)
python tools/version.py                  # shows the version
python tools/installer/make_installer.py # Windows only: dist/ClarityNet-Setup-<version>.exe
```

The Windows installer needs two build tools, here only: `pip install "pyinstaller>=6,<7"` and
[Inno Setup 6](https://jrsoftware.org/isdl.php). The app icon is `tools/installer/icon.svg`;
`src/claritynet/web/claritynet.ico` holds it drawn at sizes 16 to 256 (the installer, the program and the tray icon use it).
The installer's side picture is `tools/installer/wizard.svg`; `wizard-side-*.png` and `wizard-icon-*.png` are drawn from it and the icon.
The phone home screen icons (`src/claritynet/web/icon-*.png`, `apple-touch-icon.png`) are drawn from the app icon by
`python tools/make_icons.py` (it uses Edge, Chrome or Chromium in headless mode; run it again when the icon changes).

Every change in behaviour gets a test in the module's file in `tests/`; a bug fix gets a test that fails
without the fix.

## Project

```
clarity-net/
├── run.py                 # start from the source code
├── pyproject.toml         # package details, the claritynet command
├── tools/build_pyz.py     # builds the one-file version
├── tools/version.py       # shows the version; CI writes the release version and build ID into it
├── tools/make_icons.py    # draws the home screen icons from the app icon
├── tools/installer/       # the Windows installer: PyInstaller + Inno Setup script, the app icon
├── tests/                 # python -m unittest discover -s tests
├── docs/                  # pictures for the README
├── .github/workflows/     # test (pull requests), release (every merge to main)
└── src/claritynet/        # the app (Python) and web/ (the dashboard page)
```

## Pull requests

Branch from `main`, open a pull request, and the tests must pass. Give it a short title that says what
changed for the user. While a bundle of features is built on a `release/X.Y` branch, feature pull requests
go to that branch instead; fixes still go to `main`. The pull request form asks for the release note line and
how much the change matters to people who already run ClarityNet (the `Update:` line, below).

Contributors never need a key and never release anything: only the owner's merge into `main` makes a release,
and the signing key works only there.

## Versions and releases

Versions are MAJOR.MINOR.PATCH. The code holds only MAJOR.MINOR, as `__version__ = "1.0.dev0"` in
`src/claritynet/__init__.py` (a source checkout shows `1.0.dev0`: not a release).

- **PATCH** counts the releases of that MAJOR.MINOR. Every merge to `main` is tested and released: 1.0.0, 1.0.1 ...
- **MINOR** goes up in the pull request that adds a feature, or once for a bundle branch (`1.0.dev0` to
  `1.1.dev0`); PATCH starts again: 1.1.0.
- **MAJOR** goes up when old use stops working, only when the owner decides; MINOR and PATCH start again: 2.0.0.
- **Build ID**: every build also gets one, like `261116-0231-run57.1` (UTC date and time, CI run and attempt).
  It is shown in Settings > About, in `--version` and in the release notes, and saved reports keep it.
  It is not part of the version, so PyPI versions stay plain.

| When | What GitHub Actions does |
|---|---|
| Pull request | Tests on Linux, macOS and Windows (`test.yml`) |
| Merge to `main` | Tests, then releases the next version (`release.yml`): a draft GitHub Release with the one file and the package; a Windows job adds the installer (same version and build ID); the `publish` job signs `claritynet-update.json` and makes the release public with tag `vX.Y.Z`; then PyPI, and the `docker` job builds, tests, pushes and signs the image `ghcr.io/lucidarasoft/claritynet` from the published wheel |

The release notes are the body of the pull request merged into `main`, so write it for users (`{version}`
becomes the version number; `Closes #N` and `Update:` lines are left out). A pull request with no body gets GitHub's
generated notes. A bundle branch `release/X.Y` collects several feature pull requests and reaches `main` as
one release, so users get one download instead of one per feature.

PATCH comes from the release tags (`vX.Y.Z`), so numbers have no gaps. Version and build ID are written
into the release only, never committed. Merges that change only docs (`*.md`) or tests are not released.
Running a release again ("Re-run all jobs") keeps its version and gives a new build ID; PyPI keeps the files
it already has.

PyPI uses trusted publishing (no token). Set it up once at pypi.org > Your account > Publishing:
project `claritynet`, this repository's owner and name, workflow `release.yml`, environment `pypi`.

The Docker image (`Dockerfile`, `compose.yaml`) is built only by the `docker` job, from the wheel of the GitHub
Release, for amd64, arm64 and arm/v7. It is tested first (start-up test, size under 80 MB, ping, health check,
setup code, a clean stop, and the message for Docker's own network), then pushed with SBOM and provenance and signed
with cosign (keyless). A failure there never holds up the release; "Re-run failed jobs" retries it. After the first
push, make the package public once: the organization's Packages > `claritynet` > Package settings > Change
visibility. A local build: `python -m build --wheel`, then `docker build -t claritynet .` (one wheel in `dist/`).

### Signed updates

Every copy of ClarityNet checks GitHub once a day for `releases/latest/download/claritynet-update.json` and its
signature `claritynet-update.json.sig`, and installs only what is signed with a key it trusts
(`KEYS` in `src/claritynet/update.py`). The `publish` job writes and signs the file with `tools/sign_update.py`.

- **How much a release matters.** One line in the body of the pull request merged into `main`:
  `Update: important - <one line why>` or `Update: critical - <one line why>` (no line: normal). Normal releases
  install by themselves one to two days after release (a day, then a random
  delay of up to a day that each copy keeps: a staged rollout; a fix released in that time restarts the wait and the
  bad release is skipped); important ones at the next quiet moment and can't be skipped;
  critical ones (security fixes) within the hour, and people with automatic updates off are reminded every hour.
  The level stays for older versions: someone on a version below a critical fix keeps seeing it as critical.
- **Keys.** Two Ed25519 key pairs. The release key's private part is the secret `UPDATE_SIGNING_KEY` (its 32-byte
  seed in hex) in the GitHub environment `release-signing`, which only `main` may use. The backup key is never
  online. The owner keeps both private keys in two safe places. A unit test pins the trusted public keys, so a
  change to them shows plainly in review.
- **Release key lost or leaked.** Sign the next release with the backup key; that release trusts a new pair
  (new release key, new backup key), and the secret is replaced. Every copy keeps updating by itself.
- **Emergency stop.** If a release turns out bad, mark it pre-release (or delete its `claritynet-update.json`):
  "latest" moves back and copies that haven't updated stop seeing it. Then release a fix.
- **A test build.** `python tools/installer/make_installer.py --test-update http://127.0.0.1:8800/releases,<public key hex>`
  builds an installer that updates from a local server with a throwaway key; it is never committed or released.
