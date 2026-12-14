# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The version, kept in one place: src/claritynet/__init__.py.

The code holds MAJOR.MINOR as __version__ = "1.0.dev0" (a source checkout, not a release) and __build__ = "".
Pull requests raise MINOR for new features ("1.1.dev0") and MAJOR when old use breaks. Each release (every
merge to main) gets the next PATCH for that MAJOR.MINOR from the git tags: none yet gives X.Y.0, so PATCH
starts again at 0 after a MINOR or MAJOR change. A commit that already has a release tag keeps its version
(a re-run). The build ID (UTC date and time, CI run and attempt) is new for every build.
Both are written into CI's own copy only, never committed.

Usage:
    python tools/version.py                                print the version in the code
    python tools/version.py --release --run 57 --attempt 1 CI, main: write the release version and build ID
                                                           into this working copy, print version= and build=
    python tools/version.py --release --build ID           CI, a later job of the same release (the Windows
                                                           installer): the same version, and this build ID
    python tools/version.py [--release ...] --notes body.md  also write What's new for this version (the merged pull
                                                           request's body) into web/release-notes.json

Standard library only; --release needs git and the tags (actions/checkout with fetch-depth: 0)."""

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from sign_update import notes_of, sections_of

INIT = Path(__file__).resolve().parents[1] / "src" / "claritynet" / "__init__.py"
FIELD = r'^(__{}__ = ")([^"]*)(")'                       # a comment may follow the value
VERSION_LINE, BUILD_LINE = (re.compile(FIELD.format(name), re.M) for name in ("version", "build"))
SOURCE = re.compile(r"(\d+)\.(\d+)\.dev0")
RELEASE_TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
NOTES = INIT.parent / "web" / "release-notes.json"       # read by server.release_notes(); never committed
BUILD_ID = re.compile(r"\d{6}-\d{4}-run\d+\.\d+")


def read_field(line, path=None):
    path = path or INIT
    found = line.search(path.read_text(encoding="utf-8"))
    if not found:
        sys.exit(f"No line matching {line.pattern} in {path}.")
    return found.group(2)


def read_version(path=None):
    return read_field(VERSION_LINE, path)


def next_version(source, tags, head_tags=()):
    """The release version for the code's MAJOR.MINOR.dev0, given every tag and the tags on this commit."""
    found = SOURCE.fullmatch(source)
    if not found:
        sys.exit(f'The code holds {source}; it must be MAJOR.MINOR.dev0 (for example "1.0.dev0").')
    major, minor = found.groups()

    def patches(names):
        return [int(m.group(3)) for m in map(RELEASE_TAG.fullmatch, names) if m and m.group(1, 2) == (major, minor)]
    released_here = patches(head_tags)
    if released_here:                                          # a re-run: keep this commit's version
        return f"{major}.{minor}.{max(released_here)}"
    done = patches(tags)
    return f"{major}.{minor}.{max(done) + 1 if done else 0}"


def build_id(run, attempt, now=None):
    """Like Postman's: UTC date and time, then the CI run and attempt, for example 261116-0231-run57.1."""
    now = now or datetime.now(timezone.utc)
    return f"{now:%y%m%d-%H%M}-run{int(run)}.{int(attempt)}"


def stamp(version, build, path=None):
    """Write the release version and build ID into __init__.py, keeping everything else."""
    path = path or INIT
    if read_field(BUILD_LINE, path):
        sys.exit(f"{path} already has a build ID; stamp a fresh copy.")
    text = path.read_text(encoding="utf-8")
    for line, value in ((VERSION_LINE, version), (BUILD_LINE, build)):
        text = line.sub(lambda m, value=value: m.group(1) + value + m.group(3), text, count=1)
    path.write_text(text, encoding="utf-8")


def write_notes(body, version, path=None):
    """What's new in this version, for Settings > About and updates: the same lines as the signed update file."""
    path = path or NOTES
    path.write_text(json.dumps({"version": version, "notes": notes_of(body, version),
                                "sections": sections_of(body, version)}, ensure_ascii=False), encoding="utf-8")


def git_tags(*args):
    done = subprocess.run(["git", "tag", "--list", "v*", *args], stdout=subprocess.PIPE, check=True,
                          cwd=INIT.parent, text=True)
    return done.stdout.split()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read the ClarityNet version, or stamp a release into it.")
    parser.add_argument("--release", action="store_true", help="CI: write the release version and build ID")
    parser.add_argument("--run", type=int, help="the CI run number (with --release)")
    parser.add_argument("--attempt", type=int, default=1, help="the CI run attempt (with --release)")
    parser.add_argument("--build", help="with --release: use this build ID, from an earlier job of the same release")
    parser.add_argument("--notes", type=Path, help="also write What's new for this version from this file (the merged "
                        "pull request's body)")
    args = parser.parse_args(argv)
    body = args.notes.read_text(encoding="utf-8-sig") if args.notes else None
    if not args.release:
        if body is None:
            print(read_version())
        else:
            write_notes(body, read_version())
        return
    if args.run is None and not args.build:
        parser.error("--release needs --run (or --build)")
    if args.build and not BUILD_ID.fullmatch(args.build):
        parser.error(f"--build {args.build} is not a build ID like 261116-0231-run57.1")
    version = next_version(read_version(), git_tags(), git_tags("--points-at", "HEAD"))
    build = args.build or build_id(args.run, args.attempt)
    stamp(version, build)
    if body is not None:
        write_notes(body, version)
    print(f"version={version}\nbuild={build}")


if __name__ == "__main__":
    main()
