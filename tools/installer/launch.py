# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""What ClarityNet.exe runs: the Windows app that make_installer.py makes with PyInstaller."""

import sys


def use_console():
    """ClarityNet.exe has no console of its own. Started from a terminal (through bin\\claritynet.cmd, which waits for
    it), it writes to and reads from that terminal; started any other way (Start menu, installer, task, tray) it stays
    silent. Python's console streams for CONOUT$ and CONIN$ keep Unicode right."""
    import ctypes                                 # Windows only
    if not ctypes.windll.kernel32.AttachConsole(-1):          # ATTACH_PARENT_PROCESS: no terminal started it
        return
    sys.stdout = open("CONOUT$", "w", encoding="utf-8", errors="replace")
    sys.stderr = open("CONOUT$", "w", encoding="utf-8", errors="replace")
    sys.stdin = open("CONIN$", "r", encoding="utf-8")


if __name__ == "__main__":
    use_console()
    from claritynet.cli import main
    main()
