# Contributing to ClarityNet

Thank you for helping. ClarityNet uses only the Python standard library (3.8 or newer). Please do not add other packages.

## Quick start

```
git clone https://github.com/lucidarasoft/clarity-net
cd clarity-net
python run.py --demo                     # sample devices, to try the page
python -m unittest discover -s tests     # the tests (no network, no real user data)
```

`python run.py` scans your real network. `python run.py --server --demo` shows server mode with sign-in.

Every change in behaviour needs a test in the module's file in `tests/`. A bug fix needs a test that fails without the
fix. Keep UI text short, and put explanations in the "i" tips (`TIPS` in `src/claritynet/web/core.js`). Check the light
and dark themes and a phone width.

## Project layout

```
clarity-net/
├── run.py                 # start from the source code
├── pyproject.toml         # package details, the claritynet command
├── src/claritynet/        # the app (Python) and web/ (the dashboard page: HTML, CSS, JS, no build step)
├── tests/                 # python -m unittest discover -s tests
├── docs/                  # guides and pictures
├── tools/build_pyz.py     # builds the one-file version
├── tools/version.py       # shows the version (CI also writes the release version and build ID)
├── tools/make_icons.py    # draws the home screen icons from the app icon
├── tools/installer/       # the Windows installer: PyInstaller + Inno Setup, the app icon
├── ha-addon/              # the Home Assistant add-on
├── Dockerfile             # the Docker image (built only by the release job)
└── .github/workflows/     # test (pull requests), release (every merge to main)
```

## Builds

```
python tools/build_pyz.py                  # dist/claritynet-<version>.pyz
python -m build                            # the PyPI package (needs: pip install build)
python tools/installer/make_installer.py   # Windows only: dist/ClarityNet-Setup-<version>.exe
```

The Windows installer needs `pip install "pyinstaller>=6,<7"` and [Inno Setup 6](https://jrsoftware.org/isdl.php).
The app icon is `tools/installer/icon.svg`, and `src/claritynet/web/claritynet.ico` has it in sizes 16 to 256. The
installer's side picture is `tools/installer/wizard.svg`. `python tools/make_icons.py` draws the phone icons
(`icon-*.png`, `apple-touch-icon.png`) with a headless Edge, Chrome or Chromium. To build the Docker image
locally, run `python -m build --wheel`, then `docker build -t claritynet .` (`dist/` must have only one wheel).

## Pull requests

Branch from `main`, open a pull request, and the tests must pass. Give it a short title that says what changed for
the user. While a bundle of features is built on a `release/X.Y` branch, feature pull requests go to that branch.
Fixes still go to `main`. The pull request form asks for the release note line and how much the change matters to
people who already run ClarityNet (the `Update:` line, below).

Contributors never need a key and never release anything. Only the owner's merge into `main` makes a release.

## Versions and releases

Versions are MAJOR.MINOR.PATCH. The code holds only MAJOR.MINOR, as `__version__ = "1.1.dev0"` in
`src/claritynet/__init__.py`.

- **PATCH** counts the releases of that MAJOR.MINOR. Every merge to `main` is tested and released: 1.1.0, 1.1.1 ...
- **MINOR** goes up in the pull request that adds a feature, or once for a bundle branch. PATCH starts again.
- **MAJOR** goes up only when the owner decides.
- **Build ID**: every build also gets a build ID, like `261116-0231-run57.1` (UTC date and time, CI run and attempt). It is
  shown in Settings > About and updates and in `--version`. It is not part of the version.

Version and build ID are written into the release only, never committed. Merges that change only docs (`*.md`,
`docs/`) or tests are not released.

| When | What GitHub Actions does |
|---|---|
| Pull request | Tests on Linux, macOS and Windows (`test.yml`) |
| Merge to `main` | Tests, then `release.yml`. It makes a draft GitHub Release with the one file and the package. A Windows job adds the installer. `publish` signs `claritynet-update.json` and makes the release public with the tag `vX.Y.Z`. Then the package goes to PyPI. Last, the `docker` job builds, tests, pushes and signs the image from the published wheel |

The release notes are the body of the pull request merged into `main`, so write it for users. Write one `- ` line
for each change, in simple English, with no pull request or issue numbers. Put commands and addresses in backticks,
such as `/healthz`. `Closes #N` and `Update:` lines are left out of the notes. The `- ` lines (at most 40) also go
inside every build, for Settings > About and updates > Release notes. `###` headings group the lines in the app
too. Use them for a large release. A small release can be a plain list.

PyPI uses trusted publishing, with no token. It is set up in pypi.org > Your account > Publishing, with the project
`claritynet`, this repository, the workflow `release.yml` and the environment `pypi`.

The Docker image is built for amd64, arm64 and arm/v7, tested (start, size under 80 MB, ping, health check, setup
code, a clean stop), then pushed with SBOM and provenance and signed with cosign. A failure there never stops the
release, and "Re-run failed jobs" tries it again. A new GitHub package is private. After the first push, make the
package public once (organization > Packages > `claritynet` > Package settings > Change visibility), then choose
"Re-run failed jobs". The job checks that anyone can download the image before it publishes the Home Assistant add-on.

### Signed updates

Every copy of ClarityNet checks GitHub once a day for `claritynet-update.json` and its signature `.sig`, and installs
only what is signed with a key it trusts (`KEYS` in `src/claritynet/update.py`). The `publish` job writes and signs
the file with `tools/sign_update.py`.

- **How much a release matters.** Add one line to the body of the pull request merged into `main`:
  `Update: important - <why>` or `Update: critical - <why>`. With no such line, the release is normal. Normal releases
  install by themselves one to two days after release (a staged rollout). Important releases install at the next quiet
  moment. Critical releases (security fixes) install within the hour, and people with automatic updates off get a
  reminder every hour.
- **Keys.** Two Ed25519 key pairs. The release key's private part is the secret `UPDATE_SIGNING_KEY` in the GitHub
  environment `release-signing`, which only `main` may use. The backup key is never online. A unit test pins the
  trusted public keys.
- **Release key lost or leaked.** Sign the next release with the backup key. That release trusts a new key pair, and the
  secret is replaced. Every copy keeps updating automatically.
- **Emergency stop.** Mark a bad release as pre-release (or delete its `claritynet-update.json`). Copies that have not
  updated yet then stop seeing it. Then release a fix.
- **A test build.** `python tools/installer/make_installer.py --test-update http://127.0.0.1:8800/releases,<public key hex>`
  builds an installer that updates from a local server with a throwaway key. It is never committed or released.
