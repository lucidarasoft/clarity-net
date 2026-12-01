# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Build the Windows installer: dist/ClarityNet-Setup-<version>.exe.

PyInstaller packs Python and ClarityNet into dist/ClarityNet/ (ClarityNet.exe, with no console window),
then Inno Setup turns that folder into the installer, from claritynet.iss. CI runs this on Windows after
each release, with the release's version and build ID stamped in first (tools/version.py --release --build).

Usage (on Windows):
    pip install "pyinstaller>=6,<7"        and Inno Setup 6 (ISCC.exe)
    python tools/installer/make_installer.py

The build tools are needed here only; the app itself stays standard library only."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DIST = ROOT / "dist"
VERSION_INFO = """VSVersionInfo(
  ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1,
                    subtype=0x0, date=(0, 0)),
  kids=[StringFileInfo([StringTable("040904B0", [
          StringStruct("CompanyName", "LucidaraSoft"),
          StringStruct("FileDescription", "ClarityNet"),
          StringStruct("FileVersion", "{version}"),
          StringStruct("ProductName", "ClarityNet"),
          StringStruct("ProductVersion", "{text}"),
          StringStruct("LegalCopyright", "Copyright 2026 LucidaraSoft. Apache License 2.0"),
          StringStruct("OriginalFilename", "ClarityNet.exe")])]),
        VarFileInfo([VarStruct("Translation", [1033, 1200])])])
"""


def windows_numbers(version):
    """Windows wants four numbers: '1.0.3' -> (1, 0, 3, 0); a source checkout '1.0.dev0' -> (1, 0, 0, 0)."""
    found = [int(part) for part in re.findall(r"\d+", version.split(".dev")[0])][:4]
    return tuple(found + [0] * (4 - len(found)))


def version_info(version, text):
    """The details Windows shows in ClarityNet.exe > Properties > Details, in PyInstaller's format."""
    return VERSION_INFO.format(numbers=windows_numbers(version), version=version, text=text)


def iscc():
    """Inno Setup's compiler: on the PATH, or where its own installer puts it (for everyone or for one user)."""
    places = [Path(os.environ.get(name, "")) / "Inno Setup 6" / "ISCC.exe" for name in ("ProgramFiles(x86)", "ProgramFiles")]
    places.append(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe")
    found = shutil.which("ISCC") or next((str(place) for place in places if place.is_file()), "")
    if not found:
        sys.exit("Inno Setup 6 is not installed: https://jrsoftware.org/isdl.php")
    return found


def main():
    if sys.platform != "win32":
        sys.exit("The Windows installer is built on Windows.")
    sys.path.insert(0, str(ROOT / "src"))
    from claritynet import __version__, version_text

    work = ROOT / "build" / "installer"
    work.mkdir(parents=True, exist_ok=True)
    (work / "version-info.txt").write_text(version_info(__version__, version_text()), encoding="utf-8")
    subprocess.run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed", "--name", "ClarityNet",
                    "--icon", str(ROOT / "src" / "claritynet" / "web" / "claritynet.ico"), "--version-file", str(work / "version-info.txt"),
                    "--paths", str(ROOT / "src"),
                    "--add-data", f"{ROOT / 'src' / 'claritynet' / 'web'}{os.pathsep}claritynet/web",
                    "--distpath", str(DIST), "--workpath", str(work), "--specpath", str(work),
                    str(HERE / "launch.py")], check=True)
    subprocess.run([iscc(), f"/DAppVersion={__version__}", "/DAppNumbers=" + ".".join(map(str, windows_numbers(__version__))),
                    f"/DDistDir={DIST}", str(HERE / "claritynet.iss")], check=True)
    print(f"Made {DIST / f'ClarityNet-Setup-{__version__}.exe'}")


if __name__ == "__main__":
    main()
