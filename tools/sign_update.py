# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Write and sign claritynet-update.json for a release: what every copy of ClarityNet reads to find, check and
install the update (src/claritynet/update.py).

The manifest lists the release's files (Windows installer, one file, wheel) with their size and SHA-256, the
release notes, and the level the owner chose in the merged pull request's body:
    Update: important - Fixes wrong online times after a restart.
    Update: critical - Fixes a security problem in the dashboard.
(no line: normal). A level stays for older versions: `needed` is carried from the previous release's manifest.
The signature (Ed25519, src/claritynet/ed25519.py) goes in claritynet-update.json.sig.

Usage (the release job, with the secret UPDATE_SIGNING_KEY: the private key's 32-byte seed in hex):
    python tools/sign_update.py --dist dist --version 1.1.0 --build 261208-1012-run61.1 --body-file body.md
                                [--previous prev/claritynet-update.json]
Standard library only."""

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from claritynet.ed25519 import public_key, sign  # noqa: E402  (needs the path above)
from claritynet.update import LEVELS, MANIFEST, version_tuple  # noqa: E402

LEVEL_LINE = re.compile(r"^\s*Update:\s*(\w+)\s*(?:[-:]\s*(.*?))?\s*$", re.I)
SKIP_LINE = re.compile(r"^\s*((closes|fixes|resolves)\s+#\d+|update:)", re.I)
COMMENT = re.compile(r"<!--.*?-->", re.S)
CHECKBOX = re.compile(r"^[-*]\s+\[[ xX]\]")
FILES = {"installer": "ClarityNet-Setup-{}.exe", "pyz": "claritynet-{}.pyz", "wheel": "claritynet-{}-py3-none-any.whl"}


def level_of(body):
    """(level, reason) from the first "Update:" line of a pull request body; ("normal", "") without one."""
    for line in body.splitlines():
        found = LEVEL_LINE.match(line)
        if found:
            level = found.group(1).lower()
            if level not in LEVELS:
                print(f"Warning: unknown update level {level!r}, using normal.")
                return "normal", ""
            return level, (found.group(2) or "")[:120]
    return "normal", ""


def notes_of(body, version):
    """The release notes lines for people: list items of the body (else its lines), without Closes / Update lines,
    headings, comments or checklist items."""
    body = COMMENT.sub("", body)
    lines = [line.replace("{version}", version).strip() for line in body.splitlines()]
    lines = [line for line in lines if line and not SKIP_LINE.match(line) and not line.startswith("#") and not CHECKBOX.match(line)]
    items = [re.sub(r"^[-*]\s+", "", line) for line in lines if re.match(r"^[-*]\s+", line)]
    return [line[:300] for line in (items or lines)][:40]


def sections_of(body, version):
    """The notes in the groups of the body's headings ("### Alerts"), for the What's new dialog: [{"title", "notes"}],
    the same lines as notes_of. [] when the body has no heading over a list line: the page then shows one plain list."""
    groups, title, left = [], "", 40
    for line in COMMENT.sub("", body).splitlines():
        line = line.replace("{version}", version).strip()
        if line.startswith("#"):
            title = line.lstrip("#").strip()
        elif re.match(r"^[-*]\s+", line) and not SKIP_LINE.match(line) and not CHECKBOX.match(line) and left:
            if not groups or groups[-1]["title"] != title:
                groups.append({"title": title, "notes": []})
            groups[-1]["notes"].append(re.sub(r"^[-*]\s+", "", line)[:300])
            left -= 1
    return groups if any(group["title"] for group in groups) else []


def file_entry(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    return {"name": path.name, "size": path.stat().st_size, "sha256": digest.hexdigest()}


def build(dist, version, build_id, body, previous=None, repo="lucidarasoft/clarity-net", now=None, need=FILES):
    """The manifest as a dict. `previous`: the last release's manifest (or None)."""
    level, reason = level_of(body)
    needed = [n for n in (previous or {}).get("needed", [])
              if isinstance(n, dict) and version_tuple(n.get("below")) and version_tuple(n["below"]) <= version_tuple(version)]
    if level != "normal":
        needed.append({"below": version, "level": level, "reason": reason})
    files = {}
    for kind, pattern in need.items():
        path = Path(dist) / pattern.format(version)
        if not path.is_file():
            sys.exit(f"Missing {path}: every release needs it before it is published.")
        files[kind] = file_entry(path)
    return {"format": 1, "version": version, "build": build_id, "published": int(now or time.time()),
            "url": f"https://github.com/{repo}/releases/tag/v{version}", "notes": notes_of(body, version),
            "sections": sections_of(body, version),
            "level": level, "reason": reason, "needed": needed, "files": files}


def signed(manifest, seed):
    """(manifest bytes, signature file bytes)."""
    data = json.dumps(manifest, indent=1, ensure_ascii=False).encode("utf-8")
    key = hashlib.sha256(public_key(seed)).hexdigest()[:16]
    return data, json.dumps({"key": key, "sig": base64.b64encode(sign(seed, data)).decode("ascii")}).encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Write and sign claritynet-update.json for a release.")
    parser.add_argument("--dist", required=True, help="the folder with the release files")
    parser.add_argument("--version", required=True)
    parser.add_argument("--build", required=True)
    parser.add_argument("--body-file", required=True, help="the merged pull request's body (the release notes)")
    parser.add_argument("--previous", help="the previous release's claritynet-update.json, when there is one")
    args = parser.parse_args(argv)
    if not version_tuple(args.version):
        parser.error(f"--version {args.version} is not X.Y.Z")
    seed = bytes.fromhex(os.environ.get("UPDATE_SIGNING_KEY", "").strip() or "00")
    if len(seed) != 32:
        sys.exit("UPDATE_SIGNING_KEY must hold the private key's 32-byte seed in hex.")
    previous = None
    if args.previous and Path(args.previous).is_file():
        previous = json.loads(Path(args.previous).read_text(encoding="utf-8"))
    body = Path(args.body_file).read_text(encoding="utf-8")
    manifest = build(args.dist, args.version, args.build, body, previous, os.environ.get("GITHUB_REPOSITORY", "lucidarasoft/clarity-net"))
    data, sig = signed(manifest, seed)
    (Path(args.dist) / MANIFEST).write_bytes(data)
    (Path(args.dist) / (MANIFEST + ".sig")).write_bytes(sig)
    print(f"Signed {MANIFEST} for {args.version}: level {manifest['level']}, {len(manifest['notes'])} notes, "
          f"files {', '.join(manifest['files'])}")


if __name__ == "__main__":
    main()
