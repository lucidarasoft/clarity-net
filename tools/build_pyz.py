# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Build dist/claritynet-<version>.pyz: the whole app in one file. Run it with `python claritynet-<version>.pyz`.
Also dist/claritynet.pyz, the same file under a name that never changes (releases/latest/download/claritynet.pyz).

Usage: python tools/build_pyz.py
Standard library only, no download."""

import shutil
import tempfile
import zipapp
from pathlib import Path

from version import read_version

ROOT = Path(__file__).resolve().parents[1]


def build(out_dir=ROOT / "dist"):
    """Build the one-file app into `out_dir`, plus claritynet.pyz (a copy). Returns the versioned file's path."""
    out = Path(out_dir) / f"claritynet-{read_version()}.pyz"
    with tempfile.TemporaryDirectory() as stage:
        shutil.copytree(ROOT / "src" / "claritynet", Path(stage) / "claritynet",
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "_update_test.py"))
        for name in ("LICENSE", "NOTICE"):
            shutil.copy2(ROOT / name, Path(stage) / name)
        out.parent.mkdir(parents=True, exist_ok=True)
        zipapp.create_archive(stage, out, interpreter="/usr/bin/env python3", main="claritynet.cli:main", compressed=True)
    shutil.copyfile(out, out.with_name("claritynet.pyz"))
    return out


if __name__ == "__main__":
    built = build()
    print(f"Built {built} ({built.stat().st_size // 1024} KB)")
