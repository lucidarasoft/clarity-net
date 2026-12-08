# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""The ClarityNet icon in the Windows notification area of the taskbar: click it to
open the dashboard; right-click for Open, Scan now (and Update to X.Y.Z when there is one) and Quit. Hovering it shows how many devices are here; a small
orange dot on it means there are new devices nobody looked at yet. Windows only, through ctypes (standard library).

One thread runs the icon's message loop. It waits inside Windows until something happens to the icon, so it
uses no CPU while nobody touches it."""

import ctypes
import threading
import time
from pathlib import Path

from .system import SYSTEM
from .vendors import cache_dir

WEB = Path(__file__).parent / "web"
MENU = (("Open ClarityNet", "open"), ("Scan now", "scan"), None, ("Quit", "quit"))   # None: a line
TRAY_MESSAGE = 0x8000 + 1                       # WM_APP + 1: what Windows sends when the icon is clicked
TRAY_UPDATE = 0x8000 + 2                        # WM_APP + 2: new counts to show (sent by show())
WM_NULL, WM_DESTROY, WM_CLOSE, WM_LBUTTONUP, WM_RBUTTONUP = 0x0000, 0x0002, 0x0010, 0x0202, 0x0205
NIM_ADD, NIM_MODIFY, NIM_DELETE, NIF_MESSAGE, NIF_ICON, NIF_TIP = 0, 1, 2, 0x1, 0x2, 0x4
MF_SEPARATOR, TPM_RIGHTBUTTON, TPM_RETURNCMD = 0x800, 0x2, 0x100
IMAGE_ICON, LR_LOADFROMFILE, SM_CXSMICON = 1, 0x10, 49


def tip_text(started, status=None, update=""):
    """What hovering the icon says: 'ClarityNet · 12 devices, 9 online · 2 new', then 'Running since 1 Dec, 09:42',
    and 'Update available: 1.2.0' when there is one. `status` is (devices here, online, new), or None before the
    first scan. Windows shows at most 127 characters."""
    then = time.localtime(started)
    since = f"Running since {then.tm_mday} {time.strftime('%b, %H:%M', then)}" + (f"\nUpdate available: {update}" if update else "")
    if status is None:
        return f"ClarityNet\n{since}"
    here, online, new = status
    counts = f"{here} {'device' if here == 1 else 'devices'}, {online} online" + (f" · {new} new" if new else "")
    return f"ClarityNet · {counts}\n{since}"


def icon_file(name="claritynet.ico"):
    """An icon as a real file, which Windows needs: web/<name>, or a copy in the cache folder when ClarityNet
    runs from its one file (claritynet.pyz), where web/ is inside a zip."""
    if (WEB / name).is_file():
        return WEB / name
    data = __loader__.get_data(str(WEB / name))
    copy = cache_dir() / name
    if not copy.is_file() or copy.read_bytes() != data:
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes(data)
    return copy


class Tray:
    """`actions` maps "open", "scan", "update" and "quit" to what they do; they run on the icon's thread."""

    def __init__(self, actions, started):
        self.actions, self.started, self.status, self.update = actions, started, None, ""
        self.hwnd, self.thread, self.ready = None, None, threading.Event()

    def start(self):
        """Show the icon (Windows only). Returns whether it is showing."""
        if SYSTEM != "Windows":
            return False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.ready.wait(5)
        return self.hwnd is not None

    def stop(self):
        """Take the icon away (when ClarityNet stops)."""
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
            self.thread.join(3)

    def show(self, here, online, new, update=""):
        """New counts (and the version an update would bring, or ""), after a scan or a change. Called from any
        thread; the icon's own thread draws them, and only when they changed, so this costs nothing between scans."""
        status = (here, online, new)
        if status == self.status and update == self.update:
            return
        self.status, self.update = status, update
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(self.hwnd, TRAY_UPDATE, 0, 0)

    def entries(self):
        """The menu now: MENU, with "Update to X.Y.Z" after "Scan now" while an update waits."""
        menu = list(MENU)
        if self.update:
            menu.insert(2, (f"Update to {self.update}", "update"))
        return menu

    def choose(self, number):
        """A menu choice by its number (1 = the first entry); unknown numbers do nothing."""
        entries = [entry for entry in self.entries() if entry]
        if 1 <= number <= len(entries):
            self.actions[entries[number - 1][1]]()

    def _run(self):
        from ctypes import wintypes                # Windows types: only ever loaded on Windows
        user32, shell32, kernel32 = ctypes.windll.user32, ctypes.windll.shell32, ctypes.windll.kernel32
        lresult = ctypes.c_ssize_t
        wndproc_type = ctypes.WINFUNCTYPE(lresult, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        user32.DefWindowProcW.restype = lresult
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.TrackPopupMenu.argtypes = (wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                          wintypes.HWND, ctypes.c_void_p)

        class NotifyIconData(ctypes.Structure):    # NOTIFYICONDATAW
            _fields_ = [("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND), ("uID", wintypes.UINT),
                        ("uFlags", wintypes.UINT), ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
                        ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD), ("dwStateMask", wintypes.DWORD),
                        ("szInfo", wintypes.WCHAR * 256), ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
                        ("dwInfoFlags", wintypes.DWORD), ("guidItem", ctypes.c_byte * 16), ("hBalloonIcon", wintypes.HICON)]

        class WindowClass(ctypes.Structure):       # WNDCLASSW
            _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", wndproc_type), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                        ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

        size = user32.GetSystemMetrics(SM_CXSMICON)
        icons = [user32.LoadImageW(None, str(icon_file(name)), IMAGE_ICON, size, size, LR_LOADFROMFILE)
                 for name in ("claritynet.ico", "claritynet-new.ico")]      # plain, and with the "new devices" dot
        taskbar_restarted = user32.RegisterWindowMessageW("TaskbarCreated")
        data = NotifyIconData(cbSize=ctypes.sizeof(NotifyIconData), uID=1, uFlags=NIF_MESSAGE | NIF_ICON | NIF_TIP,
                              uCallbackMessage=TRAY_MESSAGE)

        def describe():
            data.hIcon = icons[bool(self.status and self.status[2])]
            data.szTip = tip_text(self.started, self.status, self.update)[:127]
        describe()

        def menu(hwnd):
            popup = user32.CreatePopupMenu()
            number = 0
            for entry in self.entries():
                if entry:
                    number += 1
                    user32.AppendMenuW(popup, 0, number, entry[0])
                else:
                    user32.AppendMenuW(popup, MF_SEPARATOR, 0, None)
            point = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(point))
            user32.SetForegroundWindow(hwnd)           # so the menu closes when someone clicks elsewhere
            chosen = user32.TrackPopupMenu(popup, TPM_RIGHTBUTTON | TPM_RETURNCMD, point.x, point.y, 0, hwnd, None)
            user32.PostMessageW(hwnd, WM_NULL, 0, 0)
            user32.DestroyMenu(popup)
            self.choose(chosen)

        def on_message(hwnd, message, wparam, lparam):
            if message == TRAY_MESSAGE and lparam == WM_LBUTTONUP:
                self.actions["open"]()
            elif message == TRAY_MESSAGE and lparam == WM_RBUTTONUP:
                menu(hwnd)
            elif message == TRAY_UPDATE:
                describe()
                shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(data))
            elif message == taskbar_restarted:        # Explorer restarted: put the icon back
                shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data))
            elif message == WM_CLOSE:
                user32.DestroyWindow(hwnd)
            elif message == WM_DESTROY:
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
                user32.PostQuitMessage(0)
            else:
                return user32.DefWindowProcW(hwnd, message, wparam, lparam)
            return 0

        callback = wndproc_type(on_message)            # kept in this frame for as long as the window lives
        instance = kernel32.GetModuleHandleW(None)
        user32.RegisterClassW(ctypes.byref(WindowClass(lpfnWndProc=callback, hInstance=instance, lpszClassName="ClarityNetTray")))
        self.hwnd = data.hWnd = user32.CreateWindowExW(0, "ClarityNetTray", "ClarityNet", 0, 0, 0, 0, 0,
                                                       None, None, instance, None)
        if self.hwnd:
            shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(data))
        self.ready.set()
        message = wintypes.MSG()
        while self.hwnd and user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))
