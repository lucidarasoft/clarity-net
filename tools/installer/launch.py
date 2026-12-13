# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""What ClarityNet.exe runs: the Windows app that make_installer.py makes with PyInstaller."""

import sys

FILE_TYPE_DISK, FILE_TYPE_PIPE = 1, 3             # GetFileType: a file (> out.txt) or a pipe (| more)
STD_HANDLES = ((-10, "stdin", "r"), (-11, "stdout", "w"), (-12, "stderr", "w"))   # STD_INPUT_HANDLE ...


def redirected(kernel32, number, mode):
    """The standard handle `number` as a text stream when it is a file or a pipe (`claritynet --version | more`,
    `> out.txt`); None for a console or no handle."""
    import ctypes
    import msvcrt
    kernel32.GetStdHandle.restype = ctypes.c_void_p
    kernel32.GetFileType.argtypes = (ctypes.c_void_p,)
    handle = kernel32.GetStdHandle(number)
    if not handle or handle == ctypes.c_void_p(-1).value or kernel32.GetFileType(handle) not in (FILE_TYPE_DISK, FILE_TYPE_PIPE):
        return None
    return open(msvcrt.open_osfhandle(handle, 0), mode, encoding="utf-8", errors="replace", closefd=False)


def use_console():
    """ClarityNet.exe has no console of its own. Started from a terminal (bin\\claritynet.cmd, which waits for it),
    it writes to and reads from that terminal, or to the file or pipe the output was sent to; started any other way
    (Start menu, installer, task, tray) it stays silent. Python's console streams for CONOUT$ and CONIN$ keep Unicode
    right."""
    import ctypes                                 # Windows only
    kernel32 = ctypes.windll.kernel32
    streams = {name: redirected(kernel32, number, mode) for number, name, mode in STD_HANDLES}
    missing = [(name, mode) for _, name, mode in STD_HANDLES if streams[name] is None]
    if missing and kernel32.AttachConsole(-1):    # ATTACH_PARENT_PROCESS: a terminal started it
        for name, mode in missing:
            streams[name] = open("CONIN$", "r", encoding="utf-8") if mode == "r" else open("CONOUT$", "w", encoding="utf-8", errors="replace")
    for name, stream in streams.items():
        if stream is not None:
            setattr(sys, name, stream)

if __name__ == "__main__":
    use_console()
    from claritynet.cli import main
    main()
