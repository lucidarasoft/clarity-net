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

Every change in behaviour gets a test in the module's file in `tests/`; a bug fix gets a test that fails
without the fix.

## Project

```
clarity-net/
├── run.py                 # start from the source code
├── pyproject.toml         # package details, the claritynet command
├── tools/build_pyz.py     # builds the one-file version
├── tools/version.py       # shows the version; CI writes the release version and build ID into it
├── tools/installer/       # the Windows installer: PyInstaller + Inno Setup script, the app icon
├── tests/                 # python -m unittest discover -s tests
├── docs/                  # pictures for the README
├── .github/workflows/     # test (pull requests), release (every merge to main)
└── src/claritynet/        # the app (Python) and web/ (the dashboard page)
```

## Pull requests

Branch from `main`, open a pull request, and the tests must pass. Give it a short title that says what
changed for the user. While a bundle of features is built on a `release/X.Y` branch, feature pull requests
go to that branch instead; fixes still go to `main`.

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
| Merge to `main` | Tests, then releases the next version: GitHub Release with the one file and the package, tag `vX.Y.Z`, and PyPI (`release.yml`). A Windows job then adds the installer to the same release, with the same version and build ID |

The release notes are the body of the pull request merged into `main`, so write it for users (`{version}`
becomes the version number; `Closes #N` lines are left out). A pull request with no body gets GitHub's
generated notes. A bundle branch `release/X.Y` collects several feature pull requests and reaches `main` as
one release, so users get one download instead of one per feature.

PATCH comes from the release tags (`vX.Y.Z`), so numbers have no gaps. Version and build ID are written
into the release only, never committed. Merges that change only docs (`*.md`) or tests are not released.
Running a release again ("Re-run all jobs") keeps its version and gives a new build ID; PyPI keeps the files
it already has.

PyPI uses trusted publishing (no token). Set it up once at pypi.org > Your account > Publishing:
project `claritynet`, this repository's owner and name, workflow `release.yml`, environment `pypi`.
