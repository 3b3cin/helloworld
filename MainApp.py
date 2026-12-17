# -*- coding: utf-8 -*-
"""
2Dev 2Weeks - PC Tweaker
========================
Single-file Windows optimizer focused on Fortnite: fewer processes, lower latency, snappier PC.

How it runs
-----------
One process, no helper processes and no self-relaunching. The window and the worker that applies / reverts
tweaks and runs the Live Booster live in the same process (worker = background threads).
Closing the window (X / Alt+F4) only hides it: the app keeps running in the background. Launching the app
again brings the hidden window back. Admin: Windows can't make a running process admin, so the EXE itself must ask. Build it with
PyInstaller --uac-admin (manifest requireAdministrator): Windows shows the UAC prompt BEFORE the process
starts, and that same process runs as admin. Without it the app runs without admin rights.
Modules: tweak catalog (SAFE / ADVANCED / EXPERIMENTAL, hardware-gated, verifiable, reversible), profiles,
System Tools (deep analysis, process + service managers, measured benchmarks, repair tools, history).
Before the UI opens, any running winProc.exe is closed. Only one instance can exist at a time.

Loader notes (code pulled from your server and exec'd inside the EXE)
---------------------------------------------------------------------
* Everything lives in this one file and only uses the standard library.
* Bump VERSION when you push new code.

Safety rules followed by every tweak
------------------------------------
* No driver, boot (BCD), pagefile, Defender, UAC, Windows Update or system-file changes.
* Services are only moved to Manual/Disabled where Windows keeps working without them.
* Every reversible change records the original value first (%ProgramData%\\2Dev2Weeks\\backup.json)
  and can be reverted from the Restore tab. An optional System Restore point is made before applying.
"""

import os
import sys
import re
import json
import time
import math
import zlib
import base64
import hashlib
import urllib.error
import urllib.request
import queue
import socket
import threading
import subprocess
import traceback
import ctypes
from ctypes import wintypes

IS_WINDOWS = os.name == "nt"
if IS_WINDOWS:
    import winreg

try:
    import customtkinter as ctk  # the only UI import
except Exception:
    ctk = None

# ============================================================================
#  Constants
# ============================================================================
APP_NAME = "2Dev 2Weeks"
APP_ID = "2Dev2Weeks"
VERSION = "3.0.0"
WINDOW_TITLE = "2Dev 2Weeks \u2014 PC Tweaker"
OLD_ENGINE_PORT = 47821  # port of the separate engine process from older versions (asked to stop on launch)
TASK_NAME = "2Dev2Weeks Engine"
FN_EXE = "FortniteClient-Win64-Shipping.exe"

DATA_DIR = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", APP_ID)
STATE_FILE = os.path.join(DATA_DIR, "state.json")
BACKUP_FILE = os.path.join(DATA_DIR, "backup.json")
LOG_FILE = os.path.join(DATA_DIR, "engine.log")
UI_FILE = os.path.join(DATA_DIR, "ui.json")
CRASH_FILE = os.path.join(DATA_DIR, "crash.log")
HISTORY_FILE = os.path.join(DATA_DIR, "history.json")
BENCH_FILE = os.path.join(DATA_DIR, "benchmarks.json")
LICENSE_FILE = os.path.join(DATA_DIR, "license.json")
LICENSE_KEY_TXT = os.path.join(DATA_DIR, "license_key.txt")  # the buyer's key in plain text, for reinstalls

# License keys (tools/keytool.py fills these in: `setup` writes the public key, `server` writes the URL)
LICENSE_URL = "https://2dev2weeks-keys.vercel.app"
LICENSE_PUBKEY = "3658a61c92c80b8a87047aed8c213e07f6b38018665898a450a7c1de2f2933a4"

CREATE_NO_WINDOW = 0x08000000

HIGH_PRIORITY = 0x80
ABOVE_NORMAL_PRIORITY = 0x8000
NORMAL_PRIORITY = 0x20
BELOW_NORMAL_PRIORITY = 0x4000

LIVE_KEYS = ("timer", "fn_boost", "bg_deprio", "standby", "bg_close")

# Background apps that get BELOW_NORMAL priority while Fortnite runs (restored afterwards).
BG_HOGS = {
    "onedrive.exe", "compattelrunner.exe", "widgets.exe", "phoneexperiencehost.exe", "yourphone.exe",
    "msteams.exe", "teams.exe", "steamwebhelper.exe", "epicwebhelper.exe", "dropbox.exe",
    "googledrivefs.exe", "adobearm.exe", "acrotray.exe", "searchapp.exe", "searchhost.exe",
    "officeclicktorun.exe", "skypeapp.exe", "skypebackgroundhost.exe",
}

# ============================================================================
#  Win32 plumbing (ctypes)
# ============================================================================
if IS_WINDOWS:
    HANDLE = wintypes.HANDLE
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    u32 = ctypes.WinDLL("user32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    sh32 = ctypes.WinDLL("shell32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    INVALID_HANDLE = ctypes.c_void_p(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [("dwLength", wintypes.DWORD), ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_uint64), ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64), ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64), ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64)]

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    class SYSTEM_MEMORY_LIST_INFORMATION(ctypes.Structure):
        _fields_ = [("ZeroPageCount", ctypes.c_size_t), ("FreePageCount", ctypes.c_size_t),
                    ("ModifiedPageCount", ctypes.c_size_t), ("ModifiedNoWritePageCount", ctypes.c_size_t),
                    ("BadPageCount", ctypes.c_size_t), ("PageCountByPriority", ctypes.c_size_t * 8),
                    ("RepurposedPagesByPriority", ctypes.c_size_t * 8),
                    ("ModifiedPageCountPageFile", ctypes.c_size_t)]

    k32.CreateToolhelp32Snapshot.restype = HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.argtypes = [HANDLE, ctypes.c_void_p]
    k32.Process32NextW.argtypes = [HANDLE, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [HANDLE]
    k32.OpenProcess.restype = HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.SetPriorityClass.argtypes = [HANDLE, wintypes.DWORD]
    k32.GetPriorityClass.argtypes = [HANDLE]
    k32.GetPriorityClass.restype = wintypes.DWORD
    k32.GetTickCount64.restype = ctypes.c_uint64
    k32.GetCurrentProcess.restype = HANDLE
    k32.CreateMutexW.restype = HANDLE
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = HANDLE
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.SetEvent.argtypes = [HANDLE]
    k32.OpenEventW.restype = HANDLE
    k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.WaitForSingleObject.argtypes = [HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetConsoleWindow.restype = wintypes.HWND
    k32.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    k32.GetSystemTimes.argtypes = [ctypes.POINTER(wintypes.FILETIME)] * 3
    k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
    adv.OpenProcessToken.argtypes = [HANDLE, wintypes.DWORD, ctypes.POINTER(HANDLE)]
    adv.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
    adv.AdjustTokenPrivileges.argtypes = [HANDLE, wintypes.BOOL, ctypes.c_void_p, wintypes.DWORD,
                                          ctypes.c_void_p, ctypes.c_void_p]
    sh32.ShellExecuteW.restype = ctypes.c_void_p
    sh32.ShellExecuteW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
                                   wintypes.LPCWSTR, ctypes.c_int]
    sh32.IsUserAnAdmin.restype = wintypes.BOOL
    u32.GetForegroundWindow.restype = wintypes.HWND
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    u32.GetParent.restype = wintypes.HWND
    u32.GetParent.argtypes = [wintypes.HWND]
    u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    u32.FindWindowW.restype = wintypes.HWND
    u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    u32.SetForegroundWindow.argtypes = [wintypes.HWND]
    u32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    ntdll.NtSetTimerResolution.argtypes = [wintypes.ULONG, wintypes.BOOLEAN, ctypes.POINTER(wintypes.ULONG)]
    ntdll.NtQueryTimerResolution.argtypes = [ctypes.POINTER(wintypes.ULONG)] * 3
    ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, wintypes.ULONG,
                                               ctypes.POINTER(wintypes.ULONG)]
    ntdll.NtSetSystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, wintypes.ULONG]


def is_admin():
    try:
        return bool(sh32.IsUserAnAdmin())
    except Exception:
        return False


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR),
                ("lpDirectory", wintypes.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", ctypes.c_void_p),
                ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR), ("hkeyClass", ctypes.c_void_p),
                ("dwHotKey", wintypes.DWORD), ("hIconOrMonitor", ctypes.c_void_p), ("hProcess", ctypes.c_void_p)]


ERROR_CANCELLED = 1223


def self_command(extra):
    """Command line that runs this same program (PyInstaller / Nuitka EXE, exec'd loader EXE or plain .py)."""
    exe = sys.executable
    argv0 = sys.argv[0] if sys.argv else ""
    argv0_exe = bool(argv0 and argv0.lower().endswith(".exe") and os.path.isfile(argv0)
                     and not os.path.basename(argv0).lower().startswith("python"))
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        return [os.path.abspath(argv0) if argv0_exe else exe] + list(extra)
    if argv0_exe:
        return [os.path.abspath(argv0)] + list(extra)
    script = globals().get("__file__")
    if not (script and os.path.isfile(script)):
        script = argv0 if argv0 and os.path.isfile(argv0) else None
    if script and os.path.basename(exe).lower().startswith("python"):
        exe_w = os.path.join(os.path.dirname(exe), "pythonw.exe")
        return [exe_w if os.path.isfile(exe_w) else exe, os.path.abspath(script)] + list(extra)
    return [exe] + list(extra)


def run_elevated(extra):
    """Shows the UAC prompt and starts a hidden, elevated copy of this program with `extra` arguments.
    -> (process_handle, None) or (None, error_text). Declined prompt -> error 'declined'."""
    cmd = self_command(extra)
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"  # a onefile child must unpack itself, not reuse our temp dir
    for k in list(os.environ):
        if k.startswith("_PYI_") or k == "_MEIPASS2":
            os.environ.pop(k, None)
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x40 | 0x400  # SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI
    try:
        sei.hwnd = u32.GetForegroundWindow()
    except Exception:
        sei.hwnd = None
    sei.lpVerb = "runas"
    sei.lpFile = cmd[0]
    sei.lpParameters = subprocess.list2cmdline(cmd[1:])
    sei.lpDirectory = os.path.dirname(cmd[0]) or None
    sei.nShow = 0  # SW_HIDE
    ex_fn = sh32.ShellExecuteExW
    ex_fn.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    ex_fn.restype = wintypes.BOOL
    if not ex_fn(ctypes.byref(sei)):
        err = ctypes.get_last_error() or k32.GetLastError()
        return None, "declined" if err == ERROR_CANCELLED else f"could not start (error {err})"
    if not sei.hProcess:
        return None, "started, but Windows gave no process handle"
    return sei.hProcess, None


def message_box(text, title=APP_NAME, flags=0x40):
    try:
        u32.MessageBoxW(None, text, title, flags)
    except Exception:
        pass


def list_processes():
    """[(pid, ppid, exe_name)] via Toolhelp32 - cheap, no psutil needed."""
    out = []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == INVALID_HANDLE:
        return out
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            out.append((pe.th32ProcessID, pe.th32ParentProcessID, pe.szExeFile))
            ok = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return out


def is_process_running(name):
    n = name.lower()
    return any(p[2].lower() == n for p in list_processes())


def get_priority(pid):
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return 0
    try:
        return k32.GetPriorityClass(h)
    finally:
        k32.CloseHandle(h)


def set_priority(pid, cls):
    h = k32.OpenProcess(0x0200 | 0x1000, False, pid)
    if not h:
        return False
    try:
        return bool(k32.SetPriorityClass(h, cls))
    finally:
        k32.CloseHandle(h)


def memory_status():
    m = MEMORYSTATUSEX()
    m.dwLength = ctypes.sizeof(m)
    k32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m


def total_ram_gb():
    try:
        return memory_status().ullTotalPhys / (1024 ** 3)
    except Exception:
        return 8.0


def uptime_seconds():
    try:
        return k32.GetTickCount64() / 1000.0
    except Exception:
        return 99999.0


class CpuMeter:
    def __init__(self):
        self.prev = self._times()

    @staticmethod
    def _times():
        i, k, u = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        k32.GetSystemTimes(ctypes.byref(i), ctypes.byref(k), ctypes.byref(u))
        f = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        return f(i), f(k), f(u)

    def sample(self):
        cur = self._times()
        di, dk, du = (cur[0] - self.prev[0]), (cur[1] - self.prev[1]), (cur[2] - self.prev[2])
        self.prev = cur
        total = dk + du
        return max(0.0, min(100.0, (1.0 - di / total) * 100.0)) if total > 0 else 0.0


def enable_privilege(name):
    tok = HANDLE()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0020 | 0x0008, ctypes.byref(tok)):
        return False
    try:
        luid = LUID()
        if not adv.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)(LUID_AND_ATTRIBUTES(luid, 0x2)))
        ctypes.set_last_error(0)
        adv.AdjustTokenPrivileges(tok, False, ctypes.byref(tp), 0, None, None)
        return ctypes.get_last_error() == 0
    finally:
        k32.CloseHandle(tok)


def memory_lists():
    """Returns (free_bytes, standby_bytes) or None."""
    info = SYSTEM_MEMORY_LIST_INFORMATION()
    if ntdll.NtQuerySystemInformation(80, ctypes.byref(info), ctypes.sizeof(info), None) != 0:
        return None
    page = 4096
    free = (info.ZeroPageCount + info.FreePageCount) * page
    standby = sum(info.PageCountByPriority) * page
    return free, standby


def purge_standby_list():
    """Same mechanism Windows' own memory manager exposes (used by RAMMap/ISLC). Safe: standby = cache."""
    enable_privilege("SeProfileSingleProcessPrivilege")
    cmd = ctypes.c_int(4)  # MemoryPurgeStandbyList
    return ntdll.NtSetSystemInformation(80, ctypes.byref(cmd), ctypes.sizeof(cmd)) == 0


def timer_resolution():
    """(coarsest, finest, current) in 100ns units."""
    a, b, c = wintypes.ULONG(), wintypes.ULONG(), wintypes.ULONG()
    ntdll.NtQueryTimerResolution(ctypes.byref(a), ctypes.byref(b), ctypes.byref(c))
    return a.value, b.value, c.value


def set_timer_resolution(on):
    _, finest, _ = timer_resolution()
    want = max(finest, 5000)  # 0.5 ms
    cur = wintypes.ULONG()
    ntdll.NtSetTimerResolution(want, bool(on), ctypes.byref(cur))
    return cur.value


def run(cmd, timeout=120):
    """Run a console command hidden. Returns (returncode, combined_output)."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           creationflags=CREATE_NO_WINDOW)
        raw = (p.stdout or b"") + (p.stderr or b"")
        try:
            out = raw.decode("oem", errors="replace")
        except LookupError:
            out = raw.decode("utf-8", errors="replace")
        return p.returncode, out
    except subprocess.TimeoutExpired:
        return -1, "timed out"
    except OSError as e:
        return -1, str(e)


def hide_console(only_if_owned=True):
    """Hide a console window if our EXE was built as a console app (never hides a user's terminal)."""
    try:
        hwnd = k32.GetConsoleWindow()
        if not hwnd:
            return
        if only_if_owned:
            arr = (wintypes.DWORD * 16)()
            n = k32.GetConsoleProcessList(arr, 16)
            procs = {p[0]: p[2].lower() for p in list_processes()}
            mine = procs.get(os.getpid(), "")
            others = [procs.get(arr[i], "") for i in range(min(n, 16)) if arr[i] != os.getpid()]
            if any(o and o != mine for o in others):
                return
        u32.ShowWindow(hwnd, 0)
    except Exception:
        pass


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, path)
        return True
    except Exception:
        return False


def fmt_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1024


def fmt_uptime(sec):
    sec = int(sec)
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m = sec // 60
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


# ============================================================================
#  Registry helpers
# ============================================================================
if IS_WINDOWS:
    HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    WOW64 = winreg.KEY_WOW64_64KEY
    DW, SZ, BIN = winreg.REG_DWORD, winreg.REG_SZ, winreg.REG_BINARY


def reg_read(hive, path, name):
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | WOW64) as k:
            v, t = winreg.QueryValueEx(k, name)
            return True, t, v
    except OSError:
        return False, None, None


def reg_write(hive, path, name, typ, val):
    with winreg.CreateKeyEx(HIVES[hive], path, 0, winreg.KEY_SET_VALUE | WOW64) as k:
        winreg.SetValueEx(k, name, 0, typ, val)


def reg_delete(hive, path, name):
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_SET_VALUE | WOW64) as k:
            winreg.DeleteValue(k, name)
    except FileNotFoundError:
        pass


def reg_values(hive, path):
    res = []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | WOW64) as k:
            i = 0
            while True:
                try:
                    n, v, t = winreg.EnumValue(k, i)
                except OSError:
                    break
                res.append((n, v, t))
                i += 1
    except OSError:
        pass
    return res


def reg_subkeys(hive, path):
    res = []
    try:
        with winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | WOW64) as k:
            i = 0
            while True:
                try:
                    res.append(winreg.EnumKey(k, i))
                except OSError:
                    break
                i += 1
    except OSError:
        pass
    return res


def enc(v):
    return {"__hex": bytes(v).hex()} if isinstance(v, (bytes, bytearray)) else v


def dec(v):
    return bytes.fromhex(v["__hex"]) if isinstance(v, dict) and "__hex" in v else v


# ============================================================================
#  System info
# ============================================================================
def find_fortnite():
    cands = []
    dat = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData",
                       "Epic", "UnrealEngineLauncher", "LauncherInstalled.dat")
    try:
        with open(dat, "r", encoding="utf-8-sig") as f:
            for it in json.load(f).get("InstallationList", []):
                if str(it.get("AppName", "")).lower() == "fortnite" and it.get("InstallLocation"):
                    cands.append(it["InstallLocation"])
    except Exception:
        pass
    for drive in ("C:", "D:", "E:", "F:"):
        cands += [drive + r"\Program Files\Epic Games\Fortnite", drive + r"\Epic Games\Fortnite",
                  drive + r"\Games\Fortnite", drive + r"\Fortnite"]
    for c in cands:
        exe = os.path.join(c, "FortniteGame", "Binaries", "Win64", FN_EXE)
        if os.path.isfile(exe):
            return exe
    return None


def gather_sysinfo():
    info = {}
    _, _, cpu = reg_read("HKLM", r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
    info["cpu"] = (cpu or "Unknown CPU").strip()
    info["threads"] = os.cpu_count() or 0
    gpus = []
    base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for sk in reg_subkeys("HKLM", base):
        if not sk.isdigit():
            continue
        ok, _, d = reg_read("HKLM", base + "\\" + sk, "DriverDesc")
        if ok and d and "basic" not in d.lower() and d not in gpus:
            gpus.append(d)
    info["gpu"] = ", ".join(gpus) or "Unknown GPU"
    cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    name = reg_read("HKLM", cv, "ProductName")[2] or "Windows"
    build = reg_read("HKLM", cv, "CurrentBuild")[2] or "0"
    disp = reg_read("HKLM", cv, "DisplayVersion")[2] or reg_read("HKLM", cv, "ReleaseId")[2] or ""
    try:
        if int(build) >= 22000:
            name = name.replace("Windows 10", "Windows 11")
    except ValueError:
        pass
    info["os"] = f"{name} {disp} (build {build})".replace("  ", " ")
    info["ram"] = memory_status().ullTotalPhys
    return info


# ============================================================================
#  Hardware detection + measurement helpers (PDH counters, ICMP ping, per-process stats, services)
# ============================================================================
HW = {"fast": None, "deep": None, "deep_err": None, "deep_ts": 0}
_hw_lock = threading.Lock()
_fn_cache = {"t": 0, "p": None}


class SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", wintypes.DWORD), ("BatteryFullLifeTime", wintypes.DWORD)]


def power_status():
    s = SYSTEM_POWER_STATUS()
    try:
        if k32.GetSystemPowerStatus(ctypes.byref(s)):
            return s
    except Exception:
        pass
    return None


def windows_build():
    try:
        return int(reg_read("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild")[2] or 0)
    except (TypeError, ValueError):
        return 0


def fortnite_path_cached():
    if time.time() - _fn_cache["t"] > 60:
        _fn_cache["p"], _fn_cache["t"] = find_fortnite(), time.time()
    return _fn_cache["p"]


def key_exists(hive, path):
    try:
        k = winreg.OpenKey(HIVES[hive], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        winreg.CloseKey(k)
        return True
    except OSError:
        return False


def hw_fast():
    """Cheap facts (registry + Win32 only) used to decide which tweaks apply. Cached."""
    if HW["fast"] is not None:
        return HW["fast"]
    vendors, gpus = set(), []
    base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    for sk in reg_subkeys("HKLM", base):
        if not sk.isdigit():
            continue
        d = str(reg_read("HKLM", base + "\\" + sk, "DriverDesc")[2] or "")
        prov = str(reg_read("HKLM", base + "\\" + sk, "ProviderName")[2] or "")
        s = (d + " " + prov).lower()
        if not d or any(x in s for x in ("basic display", "basic render", "remote", "virtual", "parsec", "indirect")):
            continue
        gpus.append(d)
        if "nvidia" in s:
            vendors.add("nvidia")
        if "radeon" in s or "advanced micro" in s or " amd" in " " + s:
            vendors.add("amd")
        if "intel" in s:
            vendors.add("intel")
    ps = power_status()
    battery = bool(ps) and ps.BatteryFlag not in (128, 255)
    build = windows_build()
    cpu = str(reg_read("HKLM", r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")[2] or "")
    cl = cpu.lower()
    HW["fast"] = {"gpu_vendors": sorted(vendors), "gpus": gpus, "battery": battery, "build": build,
                  "win11": build >= 22000, "cpu": cpu.strip(),
                  "cpu_vendor": "amd" if "amd" in cl else "intel" if "intel" in cl else "other",
                  "ram_gb": total_ram_gb()}
    return HW["fast"]


_DEEP_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$c=Get-CimInstance Win32_Processor | Select-Object -First 1
$o.cpu=@{name=$c.Name;cores=$c.NumberOfCores;threads=$c.NumberOfLogicalProcessors;arch=$c.Architecture;mhz=$c.MaxClockSpeed;virt=$c.VirtualizationFirmwareEnabled;l3=$c.L3CacheSize}
$o.gpus=@(Get-CimInstance Win32_VideoController | ForEach-Object { @{name=$_.Name;driver=$_.DriverVersion;date=$(if($_.DriverDate){$_.DriverDate.ToString('yyyy-MM-dd')});vendor=$_.AdapterCompatibility;w=$_.CurrentHorizontalResolution;h=$_.CurrentVerticalResolution;hz=$_.CurrentRefreshRate} })
$b=Get-CimInstance Win32_BaseBoard; $o.board=@{maker=$b.Manufacturer;model=$b.Product}
$bi=Get-CimInstance Win32_BIOS; $o.bios=@{ver=$bi.SMBIOSBIOSVersion;date=$(if($bi.ReleaseDate){$bi.ReleaseDate.ToString('yyyy-MM-dd')})}
$os=Get-CimInstance Win32_OperatingSystem; $o.os=@{caption=$os.Caption;build=$os.BuildNumber;arch=$os.OSArchitecture;boot=$(if($os.LastBootUpTime){$os.LastBootUpTime.ToString('s')})}
$cs=Get-CimInstance Win32_ComputerSystem; $o.cs=@{maker=$cs.Manufacturer;model=$cs.Model;hyperv=$cs.HypervisorPresent;pctype=$cs.PCSystemType}
$o.chassis=@((Get-CimInstance Win32_SystemEnclosure).ChassisTypes)
$o.battery=[bool](Get-CimInstance Win32_Battery)
$o.ram=@(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { @{size=$_.Capacity;speed=$_.ConfiguredClockSpeed;rated=$_.Speed} })
$o.disks=@(Get-PhysicalDisk | ForEach-Object { @{id="$($_.DeviceId)";name=$_.FriendlyName;media="$($_.MediaType)";bus="$($_.BusType)";size=$_.Size;health="$($_.HealthStatus)"} })
$o.vols=@(Get-Volume | Where-Object DriveLetter | ForEach-Object { $dn=$null; try{$dn=($_ | Get-Partition | Get-Disk).Number}catch{}; @{letter="$($_.DriveLetter)";label=$_.FileSystemLabel;fs=$_.FileSystemType;size=$_.Size;free=$_.SizeRemaining;disk="$dn"} })
$o.sysdisk="$((Get-Partition -DriveLetter $env:SystemDrive.Substring(0,1) | Get-Disk).Number)"
$o.trim="$(fsutil behavior query DisableDeleteNotify)"
$o.nics=@(Get-NetAdapter -Physical | ForEach-Object { @{name=$_.Name;desc=$_.InterfaceDescription;status="$($_.Status)";speed=$_.LinkSpeed;media="$($_.PhysicalMediaType)";idx=$_.ifIndex} })
$o.dns=@(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { @{idx=$_.InterfaceIndex;alias=$_.InterfaceAlias;servers=@($_.ServerAddresses)} })
$o.gw=@(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | ForEach-Object { "$($_.NextHop)" } | Where-Object { $_ -ne '0.0.0.0' } | Select-Object -Unique)
$dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard; $o.vbs="$($dg.VirtualizationBasedSecurityStatus)"
$mp=Get-MpComputerStatus; $o.av=@{rt=$mp.RealTimeProtectionEnabled;am=$mp.AntivirusEnabled}
$o.fw=@(Get-NetFirewallProfile | ForEach-Object { @{n="$($_.Name)";on=[bool]$_.Enabled} })
$o.plans="$(powercfg /list)"
$o.plan="$(powercfg /getactivescheme)"
$o | ConvertTo-Json -Depth 5 -Compress
"""


def hw_deep(refresh=False, max_age=60):
    """Full hardware inventory via one PowerShell/CIM call (5-15 s). Cached; thread-safe.
    refresh=True re-scans unless the last scan is younger than max_age seconds."""
    with _hw_lock:
        if HW["deep"] is not None and (not refresh or time.time() - HW["deep_ts"] < max_age):
            return HW["deep"]
        rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                       _DEEP_PS], timeout=120)
        try:
            txt = out[out.index("{"):out.rindex("}") + 1]
            HW["deep"], HW["deep_err"], HW["deep_ts"] = json.loads(txt), None, time.time()
        except (ValueError, json.JSONDecodeError) as ex:
            HW["deep_err"] = f"hardware scan failed ({ex})"
            if HW["deep"] is None:
                HW["deep"] = {}
        return HW["deep"]


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def hw_is_laptop():
    d = HW.get("deep") or {}
    ch = [int(x) for x in _as_list(d.get("chassis")) if str(x).isdigit()]
    if ch:
        return any(x in (8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32) for x in ch)
    if (d.get("cs") or {}).get("pctype") == 2:
        return True
    return hw_fast()["battery"]


def hw_disks():
    """-> (system_media 'SSD'/'HDD'/'Unknown', has_ssd, has_hdd) or None when not scanned yet."""
    d = HW.get("deep")
    if not d:
        return None
    disks = _as_list(d.get("disks"))
    media = {str(x.get("id")): str(x.get("media") or "Unspecified") for x in disks}
    sysm = media.get(str(d.get("sysdisk")), "Unknown")
    if sysm not in ("SSD", "HDD"):
        sysm = "Unknown"
    return sysm, any(m == "SSD" for m in media.values()), any(m == "HDD" for m in media.values())


def hw_trim_enabled():
    d = HW.get("deep") or {}
    m = re.search(r"DisableDeleteNotify\s*=\s*(\d)", d.get("trim") or "")
    return None if not m else m.group(1) == "0"


def hw_has_wifi():
    d = HW.get("deep")
    if not d:
        return None
    return any("802.11" in str(n.get("media")) or "wi-fi" in str(n.get("desc")).lower() or
               "wireless" in str(n.get("desc")).lower() for n in _as_list(d.get("nics")))


def plan_available(guid):
    d = HW.get("deep")
    if not d or not d.get("plans"):
        return None
    return guid.lower() in d["plans"].lower()


# ---- compatibility --------------------------------------------------------
REQ_TEXT = {
    "fortnite": "Fortnite install not found", "win11": "Windows 11 only", "win10": "Windows 10 only",
    "build19041": "needs Windows 10 2004 (build 19041) or newer", "nvidia": "no NVIDIA graphics card found",
    "amd_gpu": "no AMD graphics card found", "ssd": "no SSD found", "ssd_system": "Windows is not on an SSD",
    "wifi": "no Wi-Fi adapter found", "laptop": "laptops only", "desktop": "desktops only",
    "saver_plan": "the Power saver plan is not available on this PC (Modern Standby PCs only offer Balanced)",
}


def _req_state(req):
    """True = supported, False = not supported, None = not known yet (hardware scan still running)."""
    f = hw_fast()
    if req == "fortnite":
        return fortnite_path_cached() is not None
    if req == "win11":
        return f["win11"]
    if req == "win10":
        return not f["win11"]
    if req == "build19041":
        return f["build"] >= 19041
    if req == "nvidia":
        return "nvidia" in f["gpu_vendors"]
    if req == "amd_gpu":
        return "amd" in f["gpu_vendors"]
    if req in ("ssd", "ssd_system"):
        dk = hw_disks()
        if dk is None:
            return None
        if req == "ssd":
            return dk[1]
        return True if dk[0] == "SSD" else (False if dk[0] == "HDD" else None)
    if req == "wifi":
        return hw_has_wifi()
    if req == "laptop":
        return hw_is_laptop()
    if req == "desktop":
        return not hw_is_laptop()
    if req == "saver_plan":
        return plan_available("a1841308-3541-4fab-bc81-f71556f20b4a")
    return True


SOFT_TEXT = {
    "laptop_heat": "Laptop detected: more heat and noticeably less battery life while unplugged.",
    "laptop_battery": "Laptop detected: slightly shorter battery life.",
    "laptop_hibernate": "Laptop detected: with hibernation off, a critical battery shuts the PC down instead of "
                        "hibernating - unsaved work is lost.",
    "hdd_system": "Windows is on a hard drive (HDD): SysMain noticeably speeds up app loading there.",
}


def compat(tw):
    """-> (ok, reason, soft_warnings). ok is False only when a requirement is definitely not met."""
    for req in tw.get("requires", ()):
        st = _req_state(req)
        if st is False:
            return False, REQ_TEXT.get(req, req), []
    soft = []
    for s in tw.get("soft", ()):
        if s.startswith("laptop") and hw_is_laptop():
            soft.append(SOFT_TEXT[s])
        elif s == "hdd_system":
            dk = hw_disks()
            if dk and dk[0] == "HDD":
                soft.append(SOFT_TEXT[s])
    return True, None, soft


def needs_admin(tw):
    if tw.get("admin") is not None:
        return tw["admin"]
    for op in tw["ops"]:
        if op[0] in ("svc", "cmd", "fn", "act", "dyn") or (op[0] == "reg" and op[1] == "HKLM"):
            return True
    return False


# ---- PDH performance counters (English names, so it works on any Windows language) ----
class PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("doubleValue", ctypes.c_double)]


class PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [("szName", ctypes.c_wchar_p), ("FmtValue", PDH_FMT_COUNTERVALUE)]


class Pdh:
    FMT_DOUBLE = 0x200 | 0x8000  # PDH_FMT_DOUBLE | PDH_FMT_NOCAP100

    def __init__(self, paths):
        self.dll = ctypes.WinDLL("pdh")
        self.q = ctypes.c_void_p()
        self.c = {}
        self.multi = {n for n, path in paths.items() if "(*" in path}
        if self.dll.PdhOpenQueryW(None, None, ctypes.byref(self.q)) != 0:
            raise OSError("PdhOpenQuery failed")
        for name, path in paths.items():
            h = ctypes.c_void_p()
            if self.dll.PdhAddEnglishCounterW(self.q, ctypes.c_wchar_p(path), None, ctypes.byref(h)) == 0:
                self.c[name] = h
        self.dll.PdhCollectQueryData(self.q)

    def collect(self):
        self.dll.PdhCollectQueryData(self.q)
        out = {}
        for name, h in self.c.items():
            if name not in self.multi:
                v = PDH_FMT_COUNTERVALUE()
                if self.dll.PdhGetFormattedCounterValue(h, self.FMT_DOUBLE, None, ctypes.byref(v)) == 0:
                    out[name] = v.doubleValue
                continue
            size, count = wintypes.DWORD(0), wintypes.DWORD(0)
            self.dll.PdhGetFormattedCounterArrayW(h, self.FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count), None)
            if size.value:
                buf = (ctypes.c_byte * size.value)()
                if self.dll.PdhGetFormattedCounterArrayW(h, self.FMT_DOUBLE, ctypes.byref(size), ctypes.byref(count),
                                                         buf) == 0:
                    arr = ctypes.cast(buf, ctypes.POINTER(PDH_FMT_COUNTERVALUE_ITEM_W))
                    out[name] = [(arr[i].szName, arr[i].FmtValue.doubleValue) for i in range(count.value)]
        return out

    def close(self):
        try:
            self.dll.PdhCloseQuery(self.q)
        except Exception:
            pass


def gpu_3d_load(items):
    """Sum of the 3D-engine utilization of every process (what Task Manager shows as 'GPU 3D')."""
    if not isinstance(items, list):
        return None
    per_gpu = {}
    for name, val in items:
        if name and "engtype_3D" in name:
            m = re.search(r"(luid_0x[0-9A-Fa-f]+_0x[0-9A-Fa-f]+_phys_\d+_eng_\d+)", name)
            k = m.group(1) if m else name.split("_engtype")[0].split("pid_")[-1]
            per_gpu[k] = per_gpu.get(k, 0.0) + val  # per adapter + engine, summed over processes
    return min(100.0, max(per_gpu.values())) if per_gpu else 0.0


# ---- ICMP ping without spawning ping.exe ----------------------------------
class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", wintypes.ULONG), ("Status", wintypes.ULONG), ("RoundTripTime", wintypes.ULONG),
                ("DataSize", wintypes.USHORT), ("Reserved", wintypes.USHORT), ("Data", ctypes.c_void_p),
                ("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte), ("Flags", ctypes.c_ubyte),
                ("OptionsSize", ctypes.c_ubyte), ("OptionsData", ctypes.c_void_p)]


def ping_stats(host, count=20, interval=0.25, timeout_ms=1000):
    """Real ICMP echo round trips (1 ms resolution). Returns dict avg/min/max/jitter/loss or None."""
    if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host or ""):
        return None
    ip = wintypes.ULONG(int.from_bytes(socket.inet_aton(host), "little"))
    iph = ctypes.WinDLL("iphlpapi")
    iph.IcmpCreateFile.restype = wintypes.HANDLE
    iph.IcmpSendEcho.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD, ctypes.c_void_p,
                                 ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
    iph.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    h = iph.IcmpCreateFile()
    if not h or h == INVALID_HANDLE:
        return None
    data = ctypes.create_string_buffer(b"2dev2weeks-latency" + b"\0" * 14, 32)
    rsize = ctypes.sizeof(ICMP_ECHO_REPLY) + 32 + 8
    rbuf = ctypes.create_string_buffer(rsize)
    rtts, lost = [], 0
    try:
        for i in range(count):
            n = iph.IcmpSendEcho(h, ip, data, 32, None, rbuf, rsize, timeout_ms)
            rep = ICMP_ECHO_REPLY.from_buffer_copy(rbuf.raw[:ctypes.sizeof(ICMP_ECHO_REPLY)])
            if n and rep.Status == 0:
                rtts.append(float(rep.RoundTripTime))
            else:
                lost += 1
            if i + 1 < count:
                time.sleep(interval)
    finally:
        iph.IcmpCloseHandle(h)
    if not rtts:
        return {"avg": None, "min": None, "max": None, "jitter": None, "loss": 100.0}
    jit = sum(abs(a - b) for a, b in zip(rtts, rtts[1:])) / max(1, len(rtts) - 1)
    return {"avg": sum(rtts) / len(rtts), "min": min(rtts), "max": max(rtts), "jitter": jit,
            "loss": lost * 100.0 / count}


# ---- per-process memory / CPU ---------------------------------------------
class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t)]


def process_snapshot():
    """{pid: [name, working_set, private_bytes, cpu_time_100ns]} for every process we may open."""
    out = {}
    k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
    k32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    for pid, _, name in list_processes():
        ws = priv = cpu = 0
        h = k32.OpenProcess(0x1000, False, pid) if pid else None  # PROCESS_QUERY_LIMITED_INFORMATION
        if h:
            try:
                pm = PROCESS_MEMORY_COUNTERS_EX()
                pm.cb = ctypes.sizeof(pm)
                if k32.K32GetProcessMemoryInfo(h, ctypes.byref(pm), pm.cb):
                    ws, priv = pm.WorkingSetSize, pm.PrivateUsage
                c, e, kt, ut = (wintypes.FILETIME() for _ in range(4))
                if k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)):
                    f = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
                    cpu = f(kt) + f(ut)
            finally:
                k32.CloseHandle(h)
        out[pid] = [name, ws, priv, cpu]
    return out


def process_usage(sample_s=1.0):
    """Two snapshots -> list of dicts with name, pid, ws, private, cpu (% of the whole CPU)."""
    a = process_snapshot()
    t0 = time.perf_counter()
    time.sleep(sample_s)
    b = process_snapshot()
    dt = max(0.05, time.perf_counter() - t0)
    ncpu = os.cpu_count() or 1
    res = []
    for pid, (name, ws, priv, cpu) in b.items():
        prev = a.get(pid)
        pc = 0.0
        if prev and prev[0] == name and cpu >= prev[3]:
            pc = (cpu - prev[3]) / (dt * 1e7 * ncpu) * 100.0
        res.append({"pid": pid, "name": name, "ws": ws, "priv": priv, "cpu": min(100.0, pc)})
    return res


# ---- services --------------------------------------------------------------
class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ("type", "state", "controls", "w32exit", "svcexit", "checkpoint",
                                               "waithint", "pid", "flags")]


class ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [("name", ctypes.c_wchar_p), ("display", ctypes.c_wchar_p), ("st", SERVICE_STATUS_PROCESS)]


SVC_STATE = {1: "Stopped", 2: "Starting", 3: "Stopping", 4: "Running", 5: "Continuing", 6: "Pausing", 7: "Paused"}
SVC_START_TXT = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}

# Never changeable from the Service Manager: Windows core, networking, audio, security, updates, anti-cheat.
PROTECTED_SVCS = {s.lower() for s in (
    "RpcSs", "RpcEptMapper", "DcomLaunch", "LSM", "SamSs", "EventLog", "PlugPlay", "Power", "ProfSvc", "Schedule",
    "SENS", "Winmgmt", "BFE", "mpssvc", "WinDefend", "WdNisSvc", "Sense", "SecurityHealthService", "wscsvc",
    "SgrmBroker", "wuauserv", "UsoSvc", "WaaSMedicSvc", "BITS", "DoSvc", "CryptSvc", "TrustedInstaller", "msiserver",
    "Dhcp", "Dnscache", "NlaSvc", "nsi", "netprofm", "LanmanWorkstation", "Audiosrv", "AudioEndpointBuilder",
    "Themes", "UserManager", "StateRepository", "AppXSvc", "ClipSVC", "camsvc", "CoreMessagingRegistrar",
    "SystemEventsBroker", "TimeBrokerSvc", "BrokerInfrastructure", "gpsvc", "EasyAntiCheat", "EasyAntiCheat_EOS",
    "EpicOnlineServices", "BEService", "vgc", "vgk", "KeyIso", "VaultSvc", "Appinfo", "AppIDSvc", "Wcmsvc", "WlanSvc",
    "dot3svc", "EventSystem", "FontCache", "DeviceInstall", "DsmSvc", "StorSvc", "TokenBroker", "sppsvc", "Netman",
    "W32Time", "DispBrokerDesktopSvc", "TextInputManagementService", "WpnUserService", "webthreatdefsvc",
    "webthreatdefusersvc", "seclogon", "AppReadiness", "NgcSvc", "NgcCtnrSvc", "WinHttpAutoProxySvc", "IKEEXT",
    "PolicyAgent", "EFS", "BDESVC", "hidserv", "ShellHWDetection", "VSS", "swprv", "SDRSVC", "wbengine",
    "mpsdrv", "SamSs", "LanmanServer", "Netlogon", "cbdhsvc", "Wdiwifi", "WwanSvc")}


def svc_start_of(name):
    ok, _, st = reg_read("HKLM", SVC_ROOT + "\\" + name, "Start")
    ok2, _, dl = reg_read("HKLM", SVC_ROOT + "\\" + name, "DelayedAutoStart")
    return (st if ok else None), bool(ok2 and dl)


def list_services():
    """[{name, display, state, pid, start, delayed}] via EnumServicesStatusExW (no localized parsing)."""
    adv.OpenSCManagerW.restype = wintypes.HANDLE
    adv.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    adv.EnumServicesStatusExW.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, wintypes.DWORD,
                                          ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                                          ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                                          wintypes.LPCWSTR]
    adv.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    scm = adv.OpenSCManagerW(None, None, 0x0004)
    if not scm:
        return []
    res = []
    try:
        need, count, resume = wintypes.DWORD(0), wintypes.DWORD(0), wintypes.DWORD(0)
        adv.EnumServicesStatusExW(scm, 0, 0x30, 3, None, 0, ctypes.byref(need), ctypes.byref(count),
                                  ctypes.byref(resume), None)
        size = need.value + 4096
        buf = (ctypes.c_byte * size)()
        resume = wintypes.DWORD(0)
        if adv.EnumServicesStatusExW(scm, 0, 0x30, 3, buf, size, ctypes.byref(need), ctypes.byref(count),
                                     ctypes.byref(resume), None):
            arr = ctypes.cast(buf, ctypes.POINTER(ENUM_SERVICE_STATUS_PROCESSW))
            for i in range(count.value):
                e = arr[i]
                st, dl = svc_start_of(e.name)
                res.append({"name": e.name, "display": e.display or e.name,
                            "state": SVC_STATE.get(e.st.state, str(e.st.state)), "pid": e.st.pid,
                            "start": st, "delayed": dl})
    finally:
        adv.CloseServiceHandle(scm)
    return res


def svc_protected(name):
    n = name.lower()
    base = n.split("_")[0] if re.search(r"_[0-9a-f]{4,}$", n) else n
    return n in PROTECTED_SVCS or base in PROTECTED_SVCS


def pending_reboot():
    return (key_exists("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
            or key_exists("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"))


# ============================================================================
#  Tweak catalog
# ============================================================================
class Skip(Exception):
    """Raised by an op when the tweak does not apply to this PC (not an error)."""


def R(hive, path, name, value, typ=None):
    if typ is None:
        typ = DW if isinstance(value, int) else (BIN if isinstance(value, bytes) else SZ)
    return ("reg", hive, path, name, typ, value)


def SVC(name, start):          # start: 3 = Manual (demand), 4 = Disabled
    return ("svc", name, start)


def CMD(cmd, revert=None):
    return ("cmd", cmd, revert)


def FN(fn):                    # fn(log) -> list of backup entries
    return ("fn", fn)


def DYN(fn):                   # fn() -> list of ops, computed at apply time
    return ("dyn", fn)


def ACT(fn):                   # one-shot action fn(log)
    return ("act", fn)


TWEAKS = {}
ORDER = []

CATS = {
    "fortnite": ("Fortnite", "Game-specific tweaks for FortniteClient-Win64-Shipping.exe and how Windows schedules games."),
    "power": ("Power & CPU", "Keep the CPU awake, boosted and focused on the game in the foreground."),
    "procs": ("Processes & Services", "Fewer background processes, fewer interruptions. Services only go to Manual/Disabled where it is safe."),
    "network": ("Network & Latency", "Lower-latency networking and fewer background transfers stealing bandwidth."),
    "visual": ("Visuals & Input", "Snappier desktop, raw mouse input, and no accessibility pop-ups in the middle of a fight."),
    "privacy": ("Privacy & Background", "Switch off telemetry, ads and suggestion engines that wake up while you play."),
    "cleanup": ("Storage & Cleanup", "Storage maintenance (TRIM, Storage Sense) and one-time cleanups. Cleanups run "
                                     "once when you press Apply; storage settings can be reverted."),
}


def T(tid, cat, title, desc, ops, tags=("common",), reboot=False, rec=False, warn=None, oneshot=False,
      level=None, requires=(), soft=(), group=None, benefit=None, admin=None):
    """One tweak. level: safe / advanced / experimental. requires: hard hardware/OS requirements (see REQ_TEXT).
    soft: conditions that only add a warning. group: only one tweak of a group can be applied at a time."""
    TWEAKS[tid] = dict(id=tid, cat=cat, title=title, desc=desc, ops=ops, tags=tuple(tags), reboot=reboot,
                       rec=rec, warn=warn, oneshot=oneshot, level=level, requires=tuple(requires),
                       soft=tuple(soft), group=group, benefit=benefit, admin=admin)
    ORDER.append(tid)


# ---- helpers used by tweaks ------------------------------------------------
GUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
ULTIMATE_GUID = "e9a42b02-d5df-448d-aa00-03f14749eb61"
HIGHPERF_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
PLAN_NAME = "2Dev 2Weeks Ultimate"
USB_SUB = "2a737441-1930-4402-8d77-b2bebba308a3"
USB_SET = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"
SVC_ROOT = r"SYSTEM\CurrentControlSet\Services"
SC_START = {2: "auto", 3: "demand", 4: "disabled"}
MM = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
CDM = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
SA_BASE = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"


def _fortnite_or_skip():
    p = find_fortnite()
    if not p:
        raise Skip("Fortnite install not found")
    return p


def active_scheme():
    rc, out = run(["powercfg", "/getactivescheme"])
    m = GUID_RE.search(out)
    if not m:
        raise RuntimeError("could not read the active power plan")
    return m.group(0)


def fn_ultimate(log):
    prev = active_scheme()
    _, out = run(["powercfg", "/list"])
    ours = None
    for line in out.splitlines():
        if PLAN_NAME in line:
            g = GUID_RE.search(line)
            ours = g.group(0) if g else None
    created = False
    if not ours:
        rc, out = run(["powercfg", "-duplicatescheme", ULTIMATE_GUID])
        g = GUID_RE.search(out) if rc == 0 else None
        if g:
            ours, created = g.group(0), True
            run(["powercfg", "-changename", ours, PLAN_NAME, "Max performance plan created by 2Dev 2Weeks"])
    if not ours:
        log("warn", "  Ultimate Performance is not available here - using High Performance instead")
        ours = HIGHPERF_GUID
    if ours.lower() == prev.lower():
        log("info", "  plan is already active")
        return []
    rc, out = run(["powercfg", "/setactive", ours])
    if rc != 0:
        if created:
            run(["powercfg", "-delete", ours])
        raise RuntimeError("could not activate the plan")
    entries = []
    if created:
        entries.append({"t": "cmd", "cmd": ["powercfg", "-delete", ours]})
    entries.append({"t": "cmd", "cmd": ["powercfg", "/setactive", prev]})
    return entries  # reverted in reverse order: re-activate old plan first, then delete ours


def fn_usb_suspend(log):
    scheme = active_scheme()
    rc, out = run(["powercfg", "/query", scheme, USB_SUB, USB_SET])
    vals = re.findall(r"0x([0-9a-fA-F]+)", out)
    if rc != 0 or len(vals) < 2:
        raise Skip("USB selective suspend is not exposed on this PC")
    ac, dc = int(vals[-2], 16), int(vals[-1], 16)
    for flag in ("/setacvalueindex", "/setdcvalueindex"):
        run(["powercfg", flag, scheme, USB_SUB, USB_SET, "0"])
    run(["powercfg", "/setactive", "SCHEME_CURRENT"])
    return [{"t": "cmd", "cmd": ["powercfg", "/setactive", "SCHEME_CURRENT"]},
            {"t": "cmd", "cmd": ["powercfg", "/setdcvalueindex", scheme, USB_SUB, USB_SET, str(dc)]},
            {"t": "cmd", "cmd": ["powercfg", "/setacvalueindex", scheme, USB_SUB, USB_SET, str(ac)]}]


def fn_hibernate_off(log):
    ok, _, v = reg_read("HKLM", r"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled")
    if ok and v == 0:
        log("info", "  hibernation is already off")
        return []
    rc, out = run(["powercfg", "/hibernate", "off"])
    if rc != 0:
        raise RuntimeError(out.strip()[:160])
    return [{"t": "cmd", "cmd": ["powercfg", "/hibernate", "on"]}]


def dyn_svchost():
    kb = int(memory_status().ullTotalPhys // 1024) + 1024
    return [R("HKLM", r"SYSTEM\CurrentControlSet\Control", "SvcHostSplitThresholdInKB", kb)]


def dyn_nagle():
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    ops = []
    for sub in reg_subkeys("HKLM", base):
        p = base + "\\" + sub
        ok1, _, dhcp = reg_read("HKLM", p, "DhcpIPAddress")
        ok2, _, ip = reg_read("HKLM", p, "IPAddress")
        ips = ip if isinstance(ip, list) else [ip]
        active = (ok1 and dhcp and dhcp != "0.0.0.0") or (ok2 and any(x and x != "0.0.0.0" for x in ips))
        if active:
            ops += [R("HKLM", p, "TcpAckFrequency", 1), R("HKLM", p, "TCPNoDelay", 1), R("HKLM", p, "TcpDelAckTicks", 0)]
    if not ops:
        raise Skip("no active network interface found")
    return ops


def dyn_fn_gpu():
    return [R("HKCU", r"Software\Microsoft\DirectX\UserGpuPreferences", _fortnite_or_skip(), "GpuPreference=2;", SZ)]


def dyn_fn_fso():
    return [R("HKCU", r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers", _fortnite_or_skip(),
              "~ DISABLEDXMAXIMIZEDWINDOWEDMODE", SZ)]


def fn_mouse_now(log):
    try:
        arr = (ctypes.c_int * 3)(0, 0, 0)
        ctypes.windll.user32.SystemParametersInfoW(0x0004, 0, arr, 0x3)  # SPI_SETMOUSE, apply right now
    except Exception:
        pass
    return []


TELEMETRY_TASKS = [
    r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
    r"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
    r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
    r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
    r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
    r"\Microsoft\Windows\Feedback\Siuf\DmClient",
    r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
]


def fn_disable_tasks(log):
    parts = ["$ErrorActionPreference='SilentlyContinue'"]
    for full in TELEMETRY_TASKS:
        path, name = full.rsplit("\\", 1)
        parts.append(f"$t=Get-ScheduledTask -TaskPath '{path}\\' -TaskName '{name}'; "
                     f"if($t){{ Write-Output ('{full}|' + $t.State) }}")
    _, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "; ".join(parts)], timeout=90)
    entries = []
    for line in out.splitlines():
        if "|" not in line:
            continue
        full, state = line.strip().rsplit("|", 1)
        if full not in TELEMETRY_TASKS or state.strip().lower() == "disabled":
            continue
        rc, o = run(["schtasks", "/Change", "/TN", full, "/Disable"])
        if rc == 0:
            entries.append({"t": "cmd", "cmd": ["schtasks", "/Change", "/TN", full, "/Enable"]})
            log("info", "  disabled task " + full.rsplit("\\", 1)[1])
    return entries


def clean_path(path, min_age=0):
    """Delete files inside path (never the folder itself). Skips locked files and never follows junctions."""
    if not path or not os.path.isdir(path):
        return 0, 0
    freed, count, now, dirs_seen = 0, 0, time.time(), []
    for root, dirs, files in os.walk(path, topdown=True):
        keep = []
        for d in dirs:
            full = os.path.join(root, d)
            try:
                st = os.lstat(full)
                if getattr(st, "st_file_attributes", 0) & 0x400:  # reparse point: don't descend
                    continue
            except OSError:
                continue
            keep.append(d)
            dirs_seen.append(full)
        dirs[:] = keep
        for f in files:
            fp = os.path.join(root, f)
            try:
                st = os.lstat(fp)
                if min_age and now - st.st_mtime < min_age:
                    continue
                os.remove(fp)
                freed += st.st_size
                count += 1
            except OSError:
                pass
    for d in reversed(dirs_seen):
        try:
            os.rmdir(d)
        except OSError:
            pass
    return freed, count


def _clean_many(log, paths, min_age=0):
    total, files = 0, 0
    for p in paths:
        f, c = clean_path(p, min_age)
        total += f
        files += c
    log("ok", f"  freed {fmt_bytes(total)} ({files} files)")


def act_temp(log):
    windir = os.environ.get("WINDIR", r"C:\Windows")
    _clean_many(log, [os.environ.get("TEMP"), os.path.join(windir, "Temp")], min_age=2 * 3600)


def act_wu_cache(log):
    if is_process_running("TiWorker.exe") or is_process_running("TrustedInstaller.exe"):
        raise Skip("Windows is installing updates right now - try again later")
    if pending_reboot():
        raise Skip("an update is waiting for a restart - restart first, then clean")
    windir = os.environ.get("WINDIR", r"C:\Windows")
    rc, _ = run(["net", "stop", "wuauserv"], timeout=90)
    _clean_many(log, [os.path.join(windir, "SoftwareDistribution", "Download")])
    if rc == 0:
        run(["net", "start", "wuauserv"], timeout=90)


def act_fn_logs(log):
    if is_process_running(FN_EXE):
        raise Skip("Fortnite is running - close it first")
    base = os.path.join(os.environ.get("LOCALAPPDATA", ""), "FortniteGame", "Saved")
    _clean_many(log, [os.path.join(base, "Logs"), os.path.join(base, "Crashes")])


def act_wer(log):
    pd = os.environ.get("ProgramData", r"C:\ProgramData")
    la = os.environ.get("LOCALAPPDATA", "")
    _clean_many(log, [os.path.join(pd, r"Microsoft\Windows\WER\ReportArchive"),
                      os.path.join(pd, r"Microsoft\Windows\WER\ReportQueue"),
                      os.path.join(la, "CrashDumps"),
                      os.path.join(la, r"Microsoft\Windows\WER\ReportArchive")])


def act_shaders(log):
    if is_process_running(FN_EXE):
        raise Skip("Fortnite is running - close it first")
    la = os.environ.get("LOCALAPPDATA", "")
    _clean_many(log, [os.path.join(la, "D3DSCache"), os.path.join(la, r"NVIDIA\DXCache"),
                      os.path.join(la, r"NVIDIA\GLCache"), os.path.join(la, r"AMD\DxCache"),
                      os.path.join(la, r"AMD\DxcCache"), os.path.join(la, r"AMD\VkCache")])


def act_dns(log):
    rc, out = run(["ipconfig", "/flushdns"])
    if rc != 0:
        raise RuntimeError(out.strip()[:160])
    log("ok", "  DNS resolver cache flushed")


def act_standby(log):
    before = memory_lists()
    if purge_standby_list():
        log("ok", f"  released {fmt_bytes(before[1]) if before else 'cached'} of standby memory")
    else:
        raise RuntimeError("Windows refused the request (needs administrator)")


def act_do_cache(log):
    rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                   "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue"], timeout=120)
    log("ok", "  Delivery Optimization cache cleared")


# ---- FORTNITE --------------------------------------------------------------
T("fn_gamemode", "fortnite", "Enable Game Mode",
  "Lets Windows prioritize the game's threads and pauses Windows Update driver installs and restart prompts while you play.",
  [R("HKCU", r"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1),
   R("HKCU", r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1)], rec=True)
T("fn_gamedvr", "fortnite", "Disable Game DVR background recording",
  "Stops Xbox Game Bar from recording the last few minutes of gameplay in the background, which costs GPU encoder time and frames.",
  [R("HKCU", r"System\GameConfigStore", "GameDVR_Enabled", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\GameDVR", "AppCaptureEnabled", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", 0)], rec=True)
T("fn_priority", "fortnite", "Always launch Fortnite at High CPU priority",
  "Uses the built-in Image File Execution Options PerfOptions key so Windows itself starts FortniteClient-Win64-Shipping.exe at High priority every time.",
  [R("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\FortniteClient-Win64-Shipping.exe\PerfOptions",
     "CpuPriorityClass", 3)], tags=("uncommon",), rec=True)
T("fn_gpu", "fortnite", "Force the high-performance GPU for Fortnite",
  "Sets Windows' per-app graphics preference so laptops and dual-GPU systems never run Fortnite on the integrated GPU.",
  [DYN(dyn_fn_gpu)], rec=True)
T("fn_fso", "fortnite", "Disable fullscreen optimizations for Fortnite",
  "Gives Fortnite true exclusive fullscreen instead of the DWM-composited 'optimized' mode. Can lower input delay in Fullscreen mode.",
  [DYN(dyn_fn_fso)], tags=("uncommon",))
T("fn_mmcss", "fortnite", "Prioritize games in the multimedia scheduler",
  "Raises the 'Games' MMCSS profile: GPU priority 8, scheduling category High, SFIO priority High.",
  [R("HKLM", MM + r"\Tasks\Games", "GPU Priority", 8), R("HKLM", MM + r"\Tasks\Games", "Priority", 6),
   R("HKLM", MM + r"\Tasks\Games", "Scheduling Category", "High", SZ),
   R("HKLM", MM + r"\Tasks\Games", "SFIO Priority", "High", SZ)], rec=True)
T("fn_qos", "fortnite", "Tag Fortnite traffic as high priority (DSCP 46)",
  "Adds a Windows QoS policy that marks Fortnite's packets as Expedited Forwarding. Routers that honor QoS will move them ahead of downloads and streams.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\QoS", "Do not use NLA", "1", SZ)] +
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\QoS\2Dev2Weeks Fortnite", k, v, SZ) for k, v in (
      ("Version", "1.0"), ("Application Name", FN_EXE), ("Protocol", "*"), ("Local Port", "*"),
      ("Local IP", "*"), ("Local IP Prefix Length", "*"), ("Remote Port", "*"), ("Remote IP", "*"),
      ("Remote IP Prefix Length", "*"), ("DSCP Value", "46"), ("Throttle Rate", "-1"))],
  tags=("uncommon",), reboot=True, rec=True)
T("fn_hags", "fortnite", "Hardware-accelerated GPU scheduling",
  "Lets the GPU manage its own memory queue, which can cut latency and CPU overhead. Ignored on GPUs that don't support it.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2)], reboot=True,
  warn="Needs GTX 1000 / RX 5000 or newer with a current driver.")
T("fn_sticky", "fortnite", "Stop Sticky / Filter / Toggle Keys pop-ups",
  "Pressing Shift five times mid-build will no longer throw you to the desktop. The features still work from Settings.",
  [R("HKCU", r"Control Panel\Accessibility\StickyKeys", "Flags", "506", SZ),
   R("HKCU", r"Control Panel\Accessibility\ToggleKeys", "Flags", "58", SZ),
   R("HKCU", r"Control Panel\Accessibility\Keyboard Response", "Flags", "122", SZ)], reboot=True, rec=True)

# ---- POWER & CPU -----------------------------------------------------------
T("pw_ultimate", "power", "Ultimate Performance power plan",
  "Creates and activates Windows' hidden Ultimate Performance plan: no core parking, no CPU down-clocking between frames.",
  [FN(fn_ultimate)], rec=True, warn="Laptops: more heat and less battery while unplugged.")
T("pw_usb", "power", "Disable USB selective suspend",
  "Stops Windows from putting USB ports to sleep, which can cause micro-stutters and dropouts on mice, keyboards and headsets.",
  [FN(fn_usb_suspend)], rec=True)
T("pw_throttle", "power", "Disable power throttling",
  "Prevents Windows from forcing background-classified threads onto slow, power-saving CPU states.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling", "PowerThrottlingOff", 1)], reboot=True, rec=True)
T("pw_prio_sep", "power", "Foreground boost scheduling (Win32PrioritySeparation 0x26)",
  "Short, variable CPU time slices with a 3x boost for the focused window - the value most competitive players use.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 38)],
  tags=("uncommon",), rec=True)
T("pw_sysresp", "power", "Reserve less CPU for background multimedia",
  "Lowers SystemResponsiveness from 20% to 10% so games get more CPU time from the multimedia scheduler.",
  [R("HKLM", MM, "SystemResponsiveness", 10)], rec=True)
T("pw_timer_global", "power", "Allow system-wide timer resolution (Windows 11)",
  "Windows 11 limits high timer resolution to the process that asked for it. This restores the global behaviour so the Live Booster timer helps the game.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager\kernel", "GlobalTimerResolutionRequests", 1)],
  tags=("uncommon",), reboot=True, rec=True)
T("pw_paging_exec", "power", "Keep kernel and drivers in RAM",
  "DisablePagingExecutive stops Windows from paging kernel-mode code to disk. Only worth it with plenty of RAM.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management", "DisablePagingExecutive", 1)],
  tags=("uncommon",), reboot=True, rec=total_ram_gb() >= 15, warn="Recommended only with 16 GB of RAM or more.")
T("pw_fastboot", "power", "Disable Fast Startup",
  "Every shutdown becomes a real, clean boot, so drivers and services start fresh instead of resuming a half-hibernated kernel.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled", 0)], reboot=True)
T("pw_hibernate", "power", "Turn off hibernation (frees disk space)",
  "Deletes hiberfil.sys, freeing several GB on your system drive. Also disables Fast Startup.",
  [FN(fn_hibernate_off)], tags=("uncommon",), warn="Laptops lose the Hibernate option.")

# ---- helpers for the extra process tweaks -----------------------------------
# Per-user service templates: Windows makes a "<name>_xxxxx" copy for every user at logon from these.
# Only the ones that are safe to start on demand instead of at every logon:
USER_SVC_MANUAL = ("CDPUserSvc", "OneSyncSvc", "PimIndexMaintenanceSvc", "UnistoreSvc", "UserDataSvc",
                   "MessagingService", "BcastDVRUserService", "DevicePickerUserSvc", "DevicesFlowUserSvc",
                   "PrintWorkflowUserSvc", "P9RdrService", "PenService")


def dyn_user_svc_manual():
    """Template user services that are Automatic -> Manual (only touches ones that exist and are Auto)."""
    ops = []
    for name in USER_SVC_MANUAL:
        ok, _, start = reg_read("HKLM", SVC_ROOT + "\\" + name, "Start")
        if ok and start == 2:
            ops.append(R("HKLM", SVC_ROOT + "\\" + name, "Start", 3))
    return ops


# Leftover background apps that are safe to end at any time (they restart themselves when actually needed).
# Never: anti-cheat, Fortnite/Epic, Discord, browsers, Teams (could be in a call), drivers, explorer, security.
KILL_NOW = (
    "Widgets.exe", "WidgetService.exe", "PhoneExperienceHost.exe", "YourPhone.exe", "YourPhoneServer.exe",
    "GameBar.exe", "GameBarFTServer.exe", "GameBarPresenceWriter.exe", "Cortana.exe", "HxTsr.exe",
    "HxOutlook.exe", "SkypeApp.exe", "SkypeBackgroundHost.exe", "Microsoft.Photos.exe", "PhotosApp.exe",
    "Video.UI.exe", "Music.UI.exe", "HxCalendarAppImm.exe", "OneDrive.exe", "MicrosoftEdgeUpdate.exe",
    "GoogleUpdate.exe", "AdobeARM.exe", "AdobeCollabSync.exe", "CCXProcess.exe", "jusched.exe",
    "CompatTelRunner.exe", "DeviceCensus.exe", "Copilot.exe",
    "msedge_proxy.exe", "MicrosoftEdgeUpdateCore.exe", "OfficeC2RClient.exe", "GoogleCrashHandler.exe",
    "GoogleCrashHandler64.exe", "BraveUpdate.exe", "CrossDeviceResume.exe", "CrossDeviceService.exe",
)


def act_kill_bg(log):
    running = {p[2].lower() for p in list_processes()}
    killed = 0
    for exe in KILL_NOW:
        if exe.lower() in running:
            rc, _ = run(["taskkill", "/F", "/IM", exe], timeout=20)
            if rc == 0:
                killed += 1
                log("info", f"  ended {exe}")
    log("ok", f"  {killed} background app(s) ended")


# Startup entries that are pure convenience: the app works the same when you open it yourself.
# Never matched: audio/GPU/touchpad/peripheral drivers, security, anti-cheat, Epic itself is fine (Fortnite opens it).
STARTUP_JUNK = ("microsoftedgeautolaunch", "msedge", "opera browser assistant", "operagx", "opera gx", "spotify",
                "steam", "epicgameslauncher", "epic games launcher", "discord", "skype", "teams", "ms-teams",
                "onedrive", "cortana", "ccleaner", "itunes", "ituneshelper", "adobe creative cloud", "ccxprocess",
                "adobe acrobat synchronizer", "adobeaamupdater", "acrotray", "eadm", "eaapp", "ea app", "origin.exe",
                "battle.net", "ubisoft", "upc.exe", "goggalaxy", "gog galaxy", "riotclient", "wallpaper", "lghub_updater",
                "googledrivesync", "megasync", "utorrent", "bittorrent", "qbittorrent", "zoom", "whatsapp",
                "telegram", "messenger", "copilot", "cisco webex", "slack", "postman", "notion", "obsidian",
                "parsec", "medal", "overwolf", "outplayed", "nvidia broadcast")
STARTUP_KEEP = ("securityhealth", "rtkaud", "realtek", "nvidia", "nvcpl", "amd", "radeon", "intel", "igfx", "synaptics",
                "elan", "logi", "razer", "corsair", "steelseries", "vanguard", "easyanticheat", "battleye", "faceit",
                "esea", "defender", "malwarebytes", "bitdefender", "kaspersky", "avast", "avg", "norton", "eset",
                "dropbox", "googledrivefs", "keepass", "bitwarden", "1password", "lastpass", "rtss", "afterburner",
                APP_ID.lower())


def dyn_startup_junk():
    ops = []
    for it in list_startup():
        if not it["enabled"]:
            continue
        hay = (it["name"] + " " + it["cmd"]).lower()
        if any(k in hay for k in STARTUP_KEEP) or not any(k in hay for k in STARTUP_JUNK):
            continue
        tw = make_startup_tweak(it["id"])
        if tw:
            ops += tw["ops"]
    return ops


# Scheduled tasks that wake up background processes. Wildcards: '*' at the end of the task name.
EXTRA_TASKS = [
    r"\Microsoft\Windows\Application Experience\StartupAppTask",
    r"\Microsoft\Windows\Application Experience\PcaPatchDbTask",
    r"\Microsoft\Windows\Application Experience\MareBackup",
    r"\Microsoft\Windows\Autochk\Proxy",
    r"\Microsoft\Windows\CloudExperienceHost\CreateObjectTask",
    r"\Microsoft\Windows\Customer Experience Improvement Program\KernelCeipTask",
    r"\Microsoft\Windows\Feedback\Siuf\DmClient",
    r"\Microsoft\Windows\Maps\MapsToastTask",
    r"\Microsoft\Windows\Maps\MapsUpdateTask",
    r"\Microsoft\Windows\NetTrace\GatherNetworkInfo",
    r"\Microsoft\Windows\Power Efficiency Diagnostics\AnalyzeSystem",
    r"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
    r"\Microsoft\Windows\XblGameSave\XblGameSaveTask",
    r"\Microsoft\Windows\WwanSvc\NotificationTask",
    r"\Microsoft\Windows\Location\Notifications",
    r"\Microsoft\Windows\Location\WindowsActionDialog",
    r"\Microsoft\Windows\Shell\FamilySafetyMonitor",
    r"\Microsoft\Windows\Shell\FamilySafetyRefreshTask",
    r"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReporting",
    r"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
    r"\Microsoft\Office\OfficeTelemetryAgentLogOn2016",
    r"\Microsoft\Office\OfficeTelemetryAgentFallBack2016",
    r"\Microsoft\Office\Office ClickToRun Service Monitor",
    r"\MicrosoftEdgeUpdateTaskMachine*",
    r"\GoogleUpdateTaskMachine*",
    r"\GoogleUpdaterTaskSystem*",
    r"\BraveSoftwareUpdateTaskMachine*",
    r"\Opera scheduled assistant Autoupdate*",
    r"\Opera GX scheduled assistant Autoupdate*",
    r"\Adobe Acrobat Update Task",
    r"\OneDrive Reporting Task*",
    r"\OneDrive Standalone Update Task*",
    r"\CCleaner Update*",
    r"\CCleanerSkipUAC*",
]


def fn_disable_extra_tasks(log):
    parts = ["$ErrorActionPreference='SilentlyContinue'"]
    for full in EXTRA_TASKS:
        path, name = full.rsplit("\\", 1)
        parts.append(f"Get-ScheduledTask -TaskPath '{path}\\' -TaskName '{name}' | "
                     f"ForEach-Object {{ Write-Output ($_.TaskPath + $_.TaskName + '|' + $_.State) }}")
    _, out = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", "; ".join(parts)], timeout=120)
    entries = []
    for line in out.splitlines():
        if "|" not in line:
            continue
        full, state = line.strip().rsplit("|", 1)
        if state.strip().lower() == "disabled":
            continue
        rc, _ = run(["schtasks", "/Change", "/TN", full, "/Disable"])
        if rc == 0:
            entries.append({"t": "cmd", "cmd": ["schtasks", "/Change", "/TN", full, "/Enable"]})
            log("info", "  disabled task " + full.rsplit("\\", 1)[1])
    return entries


# ---- PROCESSES & SERVICES --------------------------------------------------
T("ps_svchost", "procs", "Group svchost.exe processes",
  "Raises SvcHostSplitThresholdInKB above your RAM size so Windows hosts services together again. Typically removes 30-70 processes.",
  [DYN(dyn_svchost)], tags=("uncommon",), reboot=True, rec=True)
T("ps_telemetry_svc", "procs", "Stop telemetry services",
  "Disables Connected User Experiences & Telemetry (DiagTrack) and sets the WAP push service to Manual.",
  [SVC("DiagTrack", 4), SVC("dmwappushservice", 3)], reboot=True, rec=True)
T("ps_misc_svc", "procs", "Set rarely-used services to Manual",
  "Maps manager, Program Compatibility Assistant, Distributed Link Tracking, Edge/Google updaters and similar. They still start on demand.",
  [SVC(s, 3) for s in ("MapsBroker", "PcaSvc", "TrkWks", "WMPNetworkSvc", "lfsvc", "RetailDemo", "Fax",
                       "edgeupdate", "edgeupdatem", "gupdate", "gupdatem", "wisvc", "WpcMonSvc")],
  reboot=True, rec=True)
T("ps_sysmain", "procs", "Disable SysMain (Superfetch)",
  "Stops pre-loading apps into RAM and the disk activity that comes with it. Best on SSD systems.",
  [SVC("SysMain", 4)], reboot=True, warn="Keep it enabled if Windows is installed on a hard drive (HDD).")
T("ps_search", "procs", "Windows Search indexer on demand",
  "Moves the indexer to Manual so it stops crawling your drives in the background. Start-menu search still works, just a bit slower.",
  [SVC("WSearch", 3)], tags=("uncommon",), reboot=True)
T("ps_spooler", "procs", "Disable Print Spooler",
  "Removes spoolsv.exe and a well-known attack surface. Only if you never print.",
  [SVC("Spooler", 4)], reboot=True, warn="Printing and 'Print to PDF' stop working until reverted.")
T("ps_bgapps", "procs", "Block Store apps from running in the background",
  "Stops UWP/Store apps (Mail, Photos, Your Phone...) from staying alive in the background.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Search", "BackgroundAppGlobalToggle", 0)], rec=True)
T("ps_widgets", "procs", "Disable Widgets / News and Interests",
  "Removes the taskbar news feed and its always-running Widgets / WebView processes.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Dsh", "AllowNewsAndInterests", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Feeds", "EnableFeeds", 0)], reboot=True, rec=True)
T("ps_copilot", "procs", "Turn off Windows Copilot",
  "Disables the Copilot sidebar and its background host via the official policy.",
  [R("HKCU", r"Software\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot", "TurnOffWindowsCopilot", 1)], reboot=True, rec=True)
T("ps_edge", "procs", "Stop Microsoft Edge running in the background",
  "Turns off Edge Startup Boost and background mode, which keep several msedge.exe processes alive after you close it.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled", 0)], tags=("uncommon",),
  warn="Edge will show 'Managed by your organization' because this uses Edge policies.")

T("ps_diag_svc", "procs", "Diagnostics & troubleshooting services on demand",
  "Diagnostic Policy, Diagnostic hosts, Troubleshooting and problem-report services stop running all the time. "
  "Windows still starts them when you open a troubleshooter.",
  [SVC(s, 3) for s in ("DPS", "WdiServiceHost", "WdiSystemHost", "diagsvc", "TroubleshootingSvc",
                       "wercplsupport", "WerSvc")], reboot=True, rec=True)
T("ps_hw_svc", "procs", "Rarely-used hardware services on demand",
  "Smart cards, NFC payments, phone/fax/telephony, scanners, sensors, fingerprint, mobile hotspot, Wi-Fi Direct, "
  "UPnP discovery and Xbox accessory services. All still start automatically the moment a device needs them.",
  [SVC(s, 3) for s in ("SCardSvr", "ScDeviceEnum", "SCPolicySvc", "SEMgrSvc", "PhoneSvc", "TapiSrv", "WalletService",
                       "icssvc", "SharedAccess", "StiSvc", "WiaRpc", "SensorService", "SensrSvc", "SensorDataService",
                       "WbioSrvc", "lltdsvc", "NaturalAuthentication", "SmsRouter", "WFDSConMgrSvc", "Wecsvc",
                       "AJRouter", "SSDPSRV", "upnphost", "CscService", "XblAuthManager", "XblGameSave",
                       "XboxNetApiSvc", "XboxGipSvc", "PrintNotify",
                       "RemoteRegistry", "SharedRealitySvc", "spectrum", "perceptionsimulation",
                       "MixedRealityOpenXRSvc", "embeddedmode", "wcncsvc")],
  reboot=True, rec=True)
T("ps_updaters", "procs", "Third-party updater & helper services on demand",
  "Adobe, Google, Edge, Brave, Mozilla and NVIDIA telemetry/update services stop sitting in memory. "
  "Updates still happen when you open those apps.",
  [SVC(s, 3) for s in ("AdobeARMservice", "AGSService", "AdobeUpdateService", "AGMService", "MozillaMaintenance",
                       "brave", "bravem", "BraveElevationService", "MicrosoftEdgeElevationService",
                       "GoogleChromeElevationService")],
  reboot=True, rec=True)
T("ps_user_svc", "procs", "Per-user sync services on demand",
  "Connected Devices, Sync Host, contacts/mail/calendar data stores, Game DVR user service and similar per-user "
  "services stop launching at every logon (one svchost each). They start when an app asks for them.",
  [DYN(dyn_user_svc_manual)], tags=("uncommon",), reboot=True, rec=True,
  warn="Mail/Calendar sync, Nearby Share and Phone Link start a few seconds slower the first time you use them.")
T("ps_bgapps_policy", "procs", "Force-block all Store apps in the background (policy)",
  "The policy version of the background-apps switch. Windows 11 22H2+ ignores the old switch; this one always works "
  "and removes most RuntimeBroker / backgroundTaskHost processes.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy", "LetAppsRunInBackground", 2)],
  tags=("uncommon",), reboot=True, rec=True,
  warn="Store apps (Mail, Phone Link, WhatsApp Store app...) only update and notify while they are open.")
T("ps_cortana", "procs", "Disable Cortana & search highlights",
  "Removes Cortana and the web 'search highlights' content that keeps the search host busy.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "EnableDynamicContentInWSB", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\SearchSettings", "IsDynamicSearchBoxEnabled", 0)],
  reboot=True, rec=True)
T("ps_chat", "procs", "Remove taskbar Chat / Teams (personal)",
  "Stops the consumer Teams chat from loading with the taskbar.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Windows Chat", "ChatIcon", 3),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarMn", 0)], rec=True)
T("ps_gamebar", "procs", "Stop Xbox Game Bar from loading in the background",
  "Game Bar no longer starts from the controller button or on game launch (GameBar / presence-writer processes).",
  [R("HKCU", r"Software\Microsoft\GameBar", "UseNexusForGameBarEnabled", 0),
   R("HKCU", r"Software\Microsoft\GameBar", "ShowStartupPanel", 0),
   ], rec=True,
  warn="Win+G overlay and Game Bar clips stop working (Game Mode stays on).")
T("ps_phonelink", "procs", "Disable Phone Link / cross-device",
  "Turns off phone-to-PC linking so Phone Link and the cross-device services stop running.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableMmx", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "EnableCdp", 0)], tags=("uncommon",), reboot=True,
  warn="Phone Link, 'Continue on PC' and Nearby Share stop working until reverted.")
T("ps_onedrive", "procs", "Disable OneDrive",
  "Stops OneDrive from running at all (official policy). Your files already on this PC stay where they are.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\OneDrive", "DisableFileSyncNGSC", 1)], tags=("uncommon",),
  reboot=True, warn="OneDrive stops syncing until reverted.")
T("ps_chrome", "procs", "Stop Chrome / Brave running after you close them",
  "Turns off 'Continue running background apps when closed', which keeps chrome.exe / brave.exe processes alive.",
  [R("HKLM", r"SOFTWARE\Policies\Google\Chrome", "BackgroundModeEnabled", 0),
   R("HKLM", r"SOFTWARE\Policies\BraveSoftware\Brave", "BackgroundModeEnabled", 0)], tags=("uncommon",),
  warn="The browser will show 'Managed by your organization' because this uses browser policies.")
T("ps_more_manual", "procs", "Push / connected-devices / IPv6-helper services on demand",
  "Push notifications, Connected Devices Platform, data-usage and IP Helper (Teredo) move "
  "to Manual. Windows starts them when something actually needs them.",
  [SVC(s, 3) for s in ("WpnService", "CDPSvc", "DusmSvc", "iphlpsvc", "InstallService",
                       "LicenseManager", "lmhosts")],
  tags=("uncommon",), reboot=True,
  warn="Notifications can arrive a little later after a restart; Xbox party chat (Teredo) may need it back on.")
T("ps_startup_junk", "procs", "Stop convenience apps from auto-starting",
  "Turns off auto-start for launchers and chat/music apps (Steam, Epic launcher, Discord, Spotify, Teams, Skype, "
  "OneDrive, Edge/Opera, Zoom, WhatsApp, Overwolf, Medal...). Drivers, audio, mouse/keyboard software, anti-cheat, "
  "antivirus and password managers are never touched. Same switch as Task Manager's Startup tab.",
  [DYN(dyn_startup_junk)], tags=("uncommon",), reboot=True, rec=True,
  warn="Those apps no longer open by themselves at sign-in - open them normally when you want them.")
T("ps_tasks_extra", "procs", "Disable background scheduled tasks",
  "Stops scheduled tasks that wake up helper processes: Edge/Google/Brave/Opera/Adobe/OneDrive/CCleaner updaters, "
  "Office telemetry, Maps, Xbox save sync, family-safety, network-trace and compatibility scans.",
  [FN(fn_disable_extra_tasks)], reboot=False, rec=True,
  warn="Browsers and Adobe still update when you open them, just not in the background.")
T("ps_explorer", "procs", "One Explorer process for all folder windows",
  "Makes sure 'Launch folder windows in a separate process' is off, so every folder window shares one explorer.exe.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "SeparateProcess", 0)], rec=True)
T("ps_recall", "procs", "Turn off Windows Recall / AI features",
  "Disables Recall snapshots, Click to Do and the AI fabric host on Windows 11 (Copilot+ PCs), which run background "
  "AI processes all the time.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
   R("HKCU", r"Software\Policies\Microsoft\Windows\WindowsAI", "DisableAIDataAnalysis", 1),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "AllowRecallEnablement", 0),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\WindowsAI", "DisableClickToDo", 1),
   SVC("WSAIFabricSvc", 3)], reboot=True, rec=True)
T("ps_inkspot", "procs", "Disable Windows Ink, Spotlight & lock-screen extras",
  "Turns off Windows Ink Workspace, Spotlight lock-screen/desktop downloads and lock-screen app status.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\WindowsInkWorkspace", "AllowWindowsInkWorkspace", 0),
   R("HKCU", r"Software\Policies\Microsoft\Windows\CloudContent", "DisableWindowsSpotlightFeatures", 1),
   R("HKCU", r"Software\Policies\Microsoft\Windows\CloudContent", "DisableSpotlightCollectionOnDesktop", 1),
   R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", "DisableLockScreenAppNotifications", 1)],
  tags=("uncommon",), reboot=True)
T("ps_store_auto", "procs", "Stop Microsoft Store auto-updating in the background",
  "Store apps update when you open the Store instead of spawning update processes while you play.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\WindowsStore", "AutoDownload", 2)], tags=("uncommon",),
  warn="Remember to update Store apps from the Store's Library page now and then.")
T("ps_vendor_svc", "procs", "GPU / chipset vendor helper services on demand",
  "Intel telemetry and management helpers, AMD Crash Defender, Apple Bonjour / mobile device, Dropbox / OneDrive "
  "updaters, EA / Logitech / Razer updaters and similar vendor services start only when needed.",
  [SVC(s, 3) for s in ("ESRV_SVC_QUEENCREEK", "SystemUsageReportSvc_QUEENCREEK", "Intel(R) TPM Provisioning Service",
                       "jhi_service", "LMS", "WMIRegistrationService", "Intel(R) Platform License Manager Service",
                       "igccservice", "cplspcon", "AMD Crash Defender Service", "AMD Log Utility",
                       "Bonjour Service", "Apple Mobile Device Service", "iPod Service", "dbupdate", "dbupdatem",
                       "OneDrive Updater Service", "EABackgroundService", "Origin Web Helper Service",
                       "Origin Client Service", "LGHUBUpdaterService", "RzActionSvc", "GameManagerService", "CorsairGamingAudioConfig", "SteelSeriesUpdateService",
                       "TeamViewer", "AnyDesk", "ZoomCptService")],
  tags=("uncommon",), reboot=True,
  warn="TeamViewer / AnyDesk won't accept incoming connections until you open them.")
T("ps_nvidia", "procs", "NVIDIA helper containers on demand",
  "NVIDIA Display Container and the GeForce Experience / NVIDIA App container stop running all the time "
  "(several 'NVIDIA Container' processes). Games and the driver are not affected.",
  [SVC(s, 3) for s in ("NVDisplay.ContainerLocalSystem", "NvContainerLocalSystem", "NvContainerNetworkService",
                       "NvTelemetryContainer", "FvSvc")], tags=("uncommon",), reboot=True,
  warn="NVIDIA Control Panel, the in-game overlay, ShadowPlay/Instant Replay and auto-driver-updates need these: "
       "revert if you use them.")
T("ps_search_off", "procs", "Disable Windows Search indexing completely",
  "Stronger than 'on demand': the indexer never runs. Start-menu app search still works; searching inside files "
  "in Explorer becomes slow.",
  [SVC("WSearch", 4)], tags=("uncommon",), reboot=True,
  warn="Outlook search and Explorer content search get slow until reverted.")
T("ps_tablet", "procs", "Touch keyboard & handwriting service on demand (Windows 10)",
  "On desktops without a touch screen this service only needs to run when the touch keyboard is opened.",
  [SVC("TabletInputService", 3)], tags=("uncommon",), reboot=True)
T("ps_kill_now", "procs", "End leftover background apps now",
  "Immediately closes Widgets, Phone Link, Game Bar, Cortana, Mail background sync, updaters (Edge, Google, Adobe) "
  "and similar helpers. Never touches Fortnite, Epic, anti-cheat, Discord, browsers or Teams.",
  [ACT(act_kill_bg)], tags=("common",), oneshot=True, rec=True)

# ---- NETWORK ---------------------------------------------------------------
T("nw_throttle", "network", "Disable network throttling",
  "Sets NetworkThrottlingIndex to off, so Windows stops capping non-multimedia network packets while audio/video plays.",
  [R("HKLM", MM, "NetworkThrottlingIndex", 0xFFFFFFFF)], reboot=True, rec=True)
T("nw_nagle", "network", "Disable Nagle's algorithm (TCP no-delay)",
  "Sends small TCP packets immediately instead of batching them. Helps launcher, voice and matchmaking traffic. Applied to active adapters.",
  [DYN(dyn_nagle)], reboot=True, rec=True)
T("nw_qos_reserve", "network", "Remove reserved QoS bandwidth",
  "Makes sure no bandwidth is held back for Windows QoS reservations.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\Psched", "NonBestEffortLimit", 0)], reboot=True, rec=True)
T("nw_delivery", "network", "Stop peer-to-peer update uploads",
  "Delivery Optimization stops uploading Windows updates to other PCs from your connection.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode", 0)], rec=True)
T("nw_tcp", "network", "Ensure optimal TCP stack settings",
  "Turns Receive-Side Scaling on and TCP window auto-tuning to normal - undoes damage left by other 'tweakers'.",
  [CMD(["netsh", "int", "tcp", "set", "global", "rss=enabled"]),
   CMD(["netsh", "int", "tcp", "set", "global", "autotuninglevel=normal"])], rec=True)
T("nw_ipv4", "network", "Prefer IPv4 over IPv6",
  "Uses Microsoft's supported 'prefer IPv4' setting (IPv6 stays enabled). Can help on ISPs with poor IPv6 routing.",
  [R("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters", "DisabledComponents", 0x20)],
  tags=("uncommon",), reboot=True)

# ---- VISUALS & INPUT -------------------------------------------------------
T("vi_effects", "visual", "Visual effects: best performance (keep smooth fonts)",
  "Turns off window animations, shadows, Aero Peek and fades while keeping ClearType text.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting", 3),
   R("HKCU", r"Control Panel\Desktop", "UserPreferencesMask", bytes.fromhex("9012038010000000"), BIN),
   R("HKCU", r"Control Panel\Desktop", "FontSmoothing", "2", SZ),
   R("HKCU", r"Control Panel\Desktop\WindowMetrics", "MinAnimate", "0", SZ),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarAnimations", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ListviewAlphaSelect", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ListviewShadow", 0),
   R("HKCU", r"Software\Microsoft\Windows\DWM", "EnableAeroPeek", 0)], reboot=True, rec=True)
T("vi_transparency", "visual", "Disable transparency effects",
  "Removes acrylic blur from the taskbar and Start, saving GPU compositor work.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0)], rec=True)
T("vi_menu", "visual", "Instant menus",
  "Removes the 400 ms delay before sub-menus open.",
  [R("HKCU", r"Control Panel\Desktop", "MenuShowDelay", "0", SZ)], reboot=True, rec=True)
T("vi_startdelay", "visual", "Remove the startup-apps delay",
  "Windows normally waits several seconds after login before starting startup apps. This removes the artificial delay.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize", "StartupDelayInMSec", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Serialize", "WaitForIdleState", 0)],
  tags=("uncommon",), rec=True)
T("vi_mouse", "visual", "Disable mouse acceleration",
  "Turns off 'Enhance pointer precision' so your aim is 1:1 with hand movement on the desktop and in menus.",
  [R("HKCU", r"Control Panel\Mouse", "MouseSpeed", "0", SZ),
   R("HKCU", r"Control Panel\Mouse", "MouseThreshold1", "0", SZ),
   R("HKCU", r"Control Panel\Mouse", "MouseThreshold2", "0", SZ), FN(fn_mouse_now)], rec=True)
T("vi_keyboard", "visual", "Fastest keyboard repeat",
  "Shortest repeat delay and fastest repeat rate - snappier held keys for editing and building.",
  [R("HKCU", r"Control Panel\Keyboard", "KeyboardDelay", "0", SZ),
   R("HKCU", r"Control Panel\Keyboard", "KeyboardSpeed", "31", SZ)], tags=("uncommon",), reboot=True)

# ---- PRIVACY & BACKGROUND --------------------------------------------------
T("pv_telemetry", "privacy", "Minimum diagnostic data",
  "Sets the telemetry policy to its lowest level allowed on your Windows edition.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0),
   R("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry", 0)], rec=True)
T("pv_tasks", "privacy", "Disable telemetry scheduled tasks",
  "Disables Compatibility Appraiser, CEIP and feedback tasks - the ones behind random CompatTelRunner CPU spikes mid-game.",
  [FN(fn_disable_tasks)], tags=("uncommon",), rec=True)
T("pv_adid", "privacy", "Disable advertising ID",
  "Apps can no longer use your advertising ID for personalized ads.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0)], rec=True)
T("pv_suggestions", "privacy", "No tips, suggestions or auto-installed apps",
  "Stops Start-menu suggestions, 'Get even more out of Windows' screens and silent sponsored app installs.",
  [R("HKCU", CDM, k, 0) for k in ("SilentInstalledAppsEnabled", "SystemPaneSuggestionsEnabled", "SoftLandingEnabled",
                                  "SubscribedContent-338388Enabled", "SubscribedContent-338389Enabled",
                                  "SubscribedContent-353694Enabled", "SubscribedContent-353696Enabled")] +
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement", "ScoobeSystemSettingEnabled", 0)],
  rec=True)
T("pv_bing", "privacy", "No web results in Start search",
  "Start search stays local: faster results, no network round-trip to Bing.",
  [R("HKCU", r"Software\Policies\Microsoft\Windows\Explorer", "DisableSearchBoxSuggestions", 1),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Search", "BingSearchEnabled", 0),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Search", "CortanaConsent", 0)], reboot=True, rec=True)
T("pv_activity", "privacy", "Disable activity history",
  "Windows stops recording and uploading the apps and files you use.",
  [R("HKLM", r"SOFTWARE\Policies\Microsoft\Windows\System", k, 0)
   for k in ("EnableActivityFeed", "PublishUserActivities", "UploadUserActivities")], rec=True)
T("pv_tailored", "privacy", "Disable tailored experiences",
  "Microsoft stops using diagnostic data for tips and ads.",
  [R("HKCU", r"Software\Policies\Microsoft\Windows\CloudContent", "DisableTailoredExperiencesWithDiagnosticData", 1)],
  rec=True)
T("pv_wer", "privacy", "Disable Windows Error Reporting uploads",
  "Crashes are no longer collected and uploaded in the background (WerFault spikes).",
  [R("HKLM", r"SOFTWARE\Microsoft\Windows\Windows Error Reporting", "Disabled", 1)], rec=True)

# ---- CLEANUP (one-shot) ----------------------------------------------------
T("cl_temp", "cleanup", "Clean temporary files",
  "Removes files older than 2 hours from your Temp and Windows\\Temp folders. Files in use are skipped.",
  [ACT(act_temp)], oneshot=True, rec=True)
T("cl_fnlogs", "cleanup", "Clean Fortnite logs and crash reports",
  "Deletes FortniteGame\\Saved\\Logs and \\Crashes. Replays and settings are untouched.",
  [ACT(act_fn_logs)], oneshot=True, rec=True)
T("cl_wer", "cleanup", "Clean error reports and crash dumps",
  "Removes queued Windows Error Reporting files and user crash dumps.",
  [ACT(act_wer)], oneshot=True, rec=True)
T("cl_wu", "cleanup", "Clean the Windows Update download cache",
  "Deletes already-installed update packages from SoftwareDistribution\\Download. Windows re-downloads anything it still needs.",
  [ACT(act_wu_cache)], tags=("uncommon",), oneshot=True)
T("cl_do", "cleanup", "Clean the Delivery Optimization cache",
  "Removes cached update chunks kept for peer-to-peer sharing.", [ACT(act_do_cache)], tags=("uncommon",), oneshot=True)
T("cl_shader", "cleanup", "Reset DirectX / GPU shader caches",
  "Fixes stutter caused by corrupted shader caches after driver updates. The first match afterwards rebuilds them.",
  [ACT(act_shaders)], tags=("uncommon",), oneshot=True, warn="Expect one match with extra stutter while shaders rebuild.")
T("cl_dns", "cleanup", "Flush DNS cache", "Clears stale DNS entries that can slow down matchmaking connections.",
  [ACT(act_dns)], oneshot=True, rec=True)
T("cl_standby", "cleanup", "Release standby memory now",
  "Empties the standby (cached) memory list so more RAM is instantly free. Same API RAMMap uses.",
  [ACT(act_standby)], tags=("uncommon",), oneshot=True)


# ---- helpers for network / power / storage / repair tweaks -------------------
IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
BALANCED_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e"
SAVER_GUID = "a1841308-3541-4fab-bc81-f71556f20b4a"
WIFI_SUB = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"
WIFI_SET = "12bbebe6-58d6-4636-95bb-3217ef867c1a"
DNS_PROVIDERS = {"cloudflare": ("Cloudflare", ("1.1.1.1", "1.0.0.1")),
                 "google": ("Google", ("8.8.8.8", "8.8.4.4")),
                 "quad9": ("Quad9", ("9.9.9.9", "149.112.112.112"))}


def _ps(cmd, timeout=120):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
               timeout=timeout)


def _dns_targets():
    """[(ifIndex, guid, [current ipv4 servers], static?)] for connected physical adapters."""
    rc, out = _ps("Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object { "
                  "$s=(Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses "
                  "-join ','; Write-Output ('' + $_.ifIndex + '|' + $_.InterfaceGuid + '|' + $s) }")
    res = []
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3 or not parts[0].isdigit():
            continue
        guid = parts[1].strip()
        servers = [x.strip() for x in parts[2].split(",") if IPV4_RE.match(x.strip())]
        static = False
        if re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", guid):
            ok, _, ns = reg_read("HKLM", r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\\" + guid,
                                 "NameServer")
            static = bool(ok and str(ns or "").strip())
        res.append((int(parts[0]), guid, servers, static))
    return res


def make_dns_fn(key):
    label, servers = DNS_PROVIDERS[key]

    def fn(log):
        targets = _dns_targets()
        if not targets:
            raise Skip("no connected network adapter")
        entries = []
        for idx, _, cur, static in targets:
            if list(cur[:2]) == list(servers):
                log("info", f"  adapter {idx}: already uses {label}")
                continue
            arg = ",".join(f"'{s}'" for s in servers)
            rc, out = _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({arg}) -ErrorAction Stop")
            if rc != 0:
                raise RuntimeError(out.strip()[:160] or "could not set DNS")
            if static and cur:
                back = ",".join(f"'{s}'" for s in cur)
                rev = f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({back})"
            else:
                rev = f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses"
            entries.append({"t": "cmd", "cmd": ["powershell", "-NoProfile", "-NonInteractive", "-Command", rev]})
            log("info", f"  adapter {idx}: {', '.join(cur) or 'automatic'} -> {', '.join(servers)}")
        run(["ipconfig", "/flushdns"])
        return entries
    fn.__doc__ = (f"Sets the IPv4 DNS servers of every connected adapter to {label} ({', '.join(servers)}). "
                  "The previous servers (or 'automatic/DHCP') are recorded per adapter and restored on revert.")
    fn.__name__ = f"fn_dns_{key}"
    return fn


def _power_index_fn(sub, setting, value, ac=True, dc=False, what="setting"):
    def fn(log):
        scheme = active_scheme()
        rc, out = run(["powercfg", "/query", scheme, sub, setting])
        vals = re.findall(r"0x([0-9a-fA-F]+)", out)
        if rc != 0 or len(vals) < 2:
            raise Skip(f"{what} is not exposed on this PC")
        old_ac, old_dc = int(vals[-2], 16), int(vals[-1], 16)
        entries = [{"t": "cmd", "cmd": ["powercfg", "/setactive", "SCHEME_CURRENT"]}]
        if ac:
            run(["powercfg", "/setacvalueindex", scheme, sub, setting, str(value)])
            entries.append({"t": "cmd", "cmd": ["powercfg", "/setacvalueindex", scheme, sub, setting, str(old_ac)]})
        if dc:
            run(["powercfg", "/setdcvalueindex", scheme, sub, setting, str(value)])
            entries.append({"t": "cmd", "cmd": ["powercfg", "/setdcvalueindex", scheme, sub, setting, str(old_dc)]})
        run(["powercfg", "/setactive", "SCHEME_CURRENT"])
        log("info", f"  {what}: {old_ac if ac else old_dc} -> {value}")
        return entries
    return fn


fn_wifi_power = _power_index_fn(WIFI_SUB, WIFI_SET, 0, ac=True, dc=False, what="Wi-Fi power saving mode (plugged in)")
fn_wifi_power.__doc__ = ("Sets the active power plan's 'Wireless Adapter Settings > Power Saving Mode' to Maximum "
                         "Performance while plugged in (battery setting untouched). Old value restored on revert.")


def _plan_fn(guid, label):
    def fn(log):
        prev = active_scheme()
        if prev.lower() == guid:
            log("info", f"  the {label} plan is already active")
            return []
        _, out = run(["powercfg", "/list"])
        if guid not in out.lower():
            raise Skip(f"the {label} plan is not available on this PC")
        rc, out = run(["powercfg", "/setactive", guid])
        if rc != 0:
            raise RuntimeError(out.strip()[:160] or "could not activate the plan")
        log("info", f"  power plan -> {label}")
        return [{"t": "cmd", "cmd": ["powercfg", "/setactive", prev]}]
    fn.__doc__ = f"Activates Windows' built-in {label} power plan. The previously active plan is re-activated on revert."
    return fn


def fn_trim_on(log):
    """Runs 'fsutil behavior set DisableDeleteNotify 0' (TRIM on for NTFS) if it is off. Revert turns it off again."""
    rc, out = run(["fsutil", "behavior", "query", "DisableDeleteNotify"])
    m = re.search(r"DisableDeleteNotify\s*=\s*(\d)", out)
    if m and m.group(1) == "0":
        log("info", "  TRIM is already enabled")
        return []
    rc, out = run(["fsutil", "behavior", "set", "DisableDeleteNotify", "0"])
    if rc != 0:
        raise RuntimeError(out.strip()[:160])
    return [{"t": "cmd", "cmd": ["fsutil", "behavior", "set", "DisableDeleteNotify", "1"]}]


def act_retrim(log):
    """Runs Windows' own 'Optimize-Volume -ReTrim' on NTFS volumes that sit on an SSD. HDDs are never touched."""
    rc, out = _ps("Get-Volume | Where-Object { $_.DriveLetter -and $_.FileSystemType -eq 'NTFS' } | ForEach-Object { "
                  "$l=$_.DriveLetter; $n=($_ | Get-Partition | Get-Disk).Number; "
                  "$m=(Get-PhysicalDisk | Where-Object DeviceId -eq \"$n\").MediaType; "
                  "if ($m -eq 'SSD') { Optimize-Volume -DriveLetter $l -ReTrim -ErrorAction SilentlyContinue; "
                  "Write-Output \"retrimmed $l`:\" } else { Write-Output \"skipped $l`: ($m)\" } }", timeout=1800)
    lines = [l.strip() for l in out.splitlines() if l.strip()]
    for l in lines[-10:]:
        log("info", "  " + l)
    if not any(l.startswith("retrimmed") for l in lines):
        raise Skip("no SSD volume found")


def act_component_cleanup(log):
    """Runs 'DISM /Online /Cleanup-Image /StartComponentCleanup' - Windows' own cleanup of superseded update files."""
    rc, out = run(["DISM", "/Online", "/Cleanup-Image", "/StartComponentCleanup"], timeout=3600)
    _log_tail(log, out)
    if rc != 0:
        raise RuntimeError(f"DISM returned {rc}")


def _log_tail(log, out, n=4):
    lines = [l.strip() for l in out.replace("\x00", "").replace("\r", "\n").splitlines() if l.strip()]
    lines = [l for l in lines if not re.fullmatch(r"[\[\]=\s\d.%]+", l)]  # drop progress bars
    for l in lines[-n:]:
        log("info", "  " + l[:200])


def act_sfc(log):
    """Runs 'sfc /scannow': checks every protected Windows file and repairs corrupted ones from the local store."""
    rc, out = run(["sfc", "/scannow"], timeout=3600)
    _log_tail(log, out, 5)
    if rc not in (0, 1):
        raise RuntimeError(f"sfc returned {rc}")


def act_dism_restore(log):
    """Runs 'DISM /Online /Cleanup-Image /RestoreHealth': repairs the component store sfc repairs from
    (downloads clean files from Windows Update)."""
    rc, out = run(["DISM", "/Online", "/Cleanup-Image", "/RestoreHealth"], timeout=3600)
    _log_tail(log, out)
    if rc != 0:
        raise RuntimeError(f"DISM returned {rc}")


def act_chkdsk_scan(log):
    """Runs 'chkdsk <system drive> /scan': an online, read-only scan of the file system (no reboot, no locking)."""
    drive = os.environ.get("SystemDrive") or "C:"
    rc, out = run(["chkdsk", drive, "/scan"], timeout=3600)
    _log_tail(log, out, 5)
    if rc not in (0, 1):
        raise RuntimeError(f"chkdsk returned {rc} - errors were found; run 'chkdsk {drive} /f' and restart")


def act_netreset(log):
    """Runs 'netsh winsock reset', 'netsh int ip reset' and 'ipconfig /flushdns'. A restart finishes it."""
    for cmd in (["netsh", "winsock", "reset"], ["netsh", "int", "ip", "reset"], ["ipconfig", "/flushdns"]):
        rc, out = run(cmd, timeout=120)
        log("info" if rc == 0 else "warn", f"  {' '.join(cmd)} -> {'ok' if rc == 0 else rc}")


def act_restart_explorer(log):
    """Ends and restarts explorer.exe (taskbar, Start, desktop). Open folder windows close."""
    run(["taskkill", "/F", "/IM", "explorer.exe"], timeout=30)
    time.sleep(1.0)
    windir = os.environ.get("WINDIR", r"C:\Windows")
    subprocess.Popen([os.path.join(windir, "explorer.exe")], close_fds=True)
    log("info", "  Explorer restarted")


def act_restore_point(log):
    """Creates a System Restore point now (System Protection must be on for the system drive)."""
    ok, msg = create_restore_point()
    log("ok" if ok else "warn", "  " + msg)
    if not ok:
        raise RuntimeError("restore point not created")


def act_power_report(log):
    """Runs 'powercfg /energy' style checks quickly: lists the active plan and devices allowed to wake the PC."""
    _, plan = run(["powercfg", "/getactivescheme"])
    log("info", "  " + plan.strip())
    _, wake = run(["powercfg", "/devicequery", "wake_armed"])
    for l in [x.strip() for x in wake.splitlines() if x.strip()][:8]:
        log("info", "  can wake the PC: " + l)


# ---- NETWORK (new) -----------------------------------------------------------
for _k, (_label, _srv) in DNS_PROVIDERS.items():
    T(f"nw_dns_{_k}", "network", f"Use {_label} DNS ({_srv[0]})",
      f"Points the connected adapters at {_label}'s public DNS. DNS only affects how fast names are looked up "
      "(store pages, launcher, matchmaking lookup) - it does not change in-game ping. Measure it with the latency "
      "test in Benchmark before and after.",
      [FN(make_dns_fn(_k))], group="dns", level="safe",
      benefit="Faster or more reliable name lookups if your ISP's DNS is slow or flaky. No effect on game ping.",
      warn="Only one DNS provider can be active at a time. Company/school networks may need their own DNS.")
T("nw_wifi_power", "network", "Wi-Fi adapter: maximum performance while plugged in",
  "Stops the Wi-Fi card from dozing between packets while on AC power, which can cause latency spikes. "
  "The battery setting is left alone.",
  [FN(fn_wifi_power)], requires=("wifi",), level="safe",
  benefit="Fewer Wi-Fi latency spikes while plugged in (measure jitter in Benchmark). Ethernet is still better.")

# ---- POWER (new) ---------------------------------------------------------------
T("pw_balanced", "power", "Use the Balanced power plan",
  "Switches to Windows' default Balanced plan - modern CPUs still boost to full speed under load, with lower idle "
  "power and heat.", [FN(_plan_fn(BALANCED_GUID, "Balanced"))], group="plan", level="safe",
  benefit="Lower idle power use and heat; good for laptops and everyday use.")
T("pw_saver", "power", "Use the Power saver plan",
  "Switches to Windows' Power saver plan: caps CPU performance to stretch battery life.",
  [FN(_plan_fn(SAVER_GUID, "Power saver"))], group="plan", requires=("saver_plan",), level="safe",
  benefit="Longer battery life. Lower performance - not for gaming.", warn="Games and heavy apps run slower.")

# ---- STORAGE (cleanup category) ---------------------------------------------------
T("st_storagesense", "cleanup", "Turn on Storage Sense (temp files, weekly)",
  "Windows' own automatic cleanup: removes temporary files every week. Recycle Bin and Downloads are NOT touched.",
  [R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "01", 1),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "04", 1),
   R("HKCU", r"Software\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy", "2048", 7)],
  level="safe", rec=True, benefit="Keeps temp files from piling up without running a cleaner yourself.")
T("st_trim_on", "cleanup", "Make sure TRIM is enabled for SSDs",
  "TRIM lets the SSD know which blocks are free, keeping write speed up over time. Windows enables it by default; "
  "some tools turn it off.", [FN(fn_trim_on)], requires=("ssd",), level="safe", rec=True,
  benefit="Restores sustained SSD write performance if TRIM had been turned off.")
T("st_retrim", "cleanup", "Run SSD TRIM now (SSDs only)",
  "Runs Windows' own retrim on NTFS volumes that are on an SSD - the same thing 'Optimize Drives' does for SSDs. "
  "Hard drives are skipped, and SSDs are never defragmented.",
  [ACT(act_retrim)], oneshot=True, requires=("ssd",), level="safe")
T("st_component", "cleanup", "Clean up old Windows update components",
  "Runs DISM StartComponentCleanup, Windows' own removal of superseded update files in WinSxS. Can take 10+ "
  "minutes and frees anywhere from nothing to several GB.",
  [ACT(act_component_cleanup)], oneshot=True, level="advanced",
  warn="Takes a while; updates installed before the cleanup can no longer be uninstalled.")

# ---- TOOLS & REPAIR (one-shot, shown on the System Tools page) -----------------
CATS["tools"] = ("Tools & Repair", "Windows' own repair tools, run in the background with their output in the log.")
T("tl_sfc", "tools", "System File Checker (sfc /scannow)",
  "Checks every protected Windows file and repairs corrupted ones. Takes 5-20 minutes.",
  [ACT(act_sfc)], oneshot=True, level="safe")
T("tl_dism", "tools", "Repair the Windows image (DISM RestoreHealth)",
  "Repairs the component store that System File Checker uses as its source. Run it when SFC can't fix files. "
  "Needs internet; 10-30 minutes.", [ACT(act_dism_restore)], oneshot=True, level="safe")
T("tl_chkdsk", "tools", "Scan the system drive for file-system errors",
  "Online chkdsk scan - read-only, no restart, the drive stays usable.", [ACT(act_chkdsk_scan)], oneshot=True,
  level="safe")
T("tl_netreset", "tools", "Reset the network stack",
  "Resets Winsock and TCP/IP to Windows defaults - fixes broken connectivity left behind by VPNs, malware "
  "cleaners or other tweakers.", [ACT(act_netreset)], oneshot=True, reboot=True, level="advanced",
  warn="Manually-set IP addresses are cleared and VPN clients may need reinstalling. Restart required.")
T("tl_explorer", "tools", "Restart Windows Explorer",
  "Fixes a frozen taskbar or Start menu without signing out.", [ACT(act_restart_explorer)], oneshot=True,
  level="safe", admin=False)
T("tl_restore_point", "tools", "Create a System Restore point now",
  "A full Windows-level snapshot of system settings you can roll back to from Windows Recovery.",
  [ACT(act_restore_point)], oneshot=True, level="safe")
T("tl_power_report", "tools", "Power plan & wake-device report",
  "Shows the active power plan and which devices are allowed to wake the PC from sleep.",
  [ACT(act_power_report)], oneshot=True, level="safe", admin=False)


# ---- Classification, honest notes, compatibility rules -----------------------------
EXPERIMENTAL = {
    "nw_nagle": "Fortnite's game traffic is UDP, so this cannot change in-match ping. It only affects small TCP "
                "sends (launcher, some voice/chat apps).",
    "nw_qos_reserve": "Windows only reserves bandwidth for apps that request QoS, so on most PCs this changes "
                      "nothing measurable.",
    "nw_throttle": "Only matters while MMCSS multimedia playback is running; usually not measurable in games.",
    "nw_ipv4": "Only helps when your ISP routes IPv6 worse than IPv4 - compare with the Benchmark ping test.",
    "fn_mmcss": "Only affects programs that register with the MMCSS 'Games' task; most games, Fortnite included, "
                "don't.",
    "fn_qos": "Only helps if your router honors DSCP tags - most home routers ignore them.",
    "pw_prio_sep": "0x26 is very close to Windows' default desktop behaviour; differences are rarely measurable.",
    "pw_sysresp": "Only changes how MMCSS-scheduled threads share the CPU; rarely measurable.",
    "pw_timer_global": "Lets any app's high-resolution timer request apply system-wide. Raises idle power use; "
                       "benefit depends on the game.",
    "pw_paging_exec": "Modern Windows rarely pages out kernel code when RAM is sufficient; usually not measurable.",
}
ADVANCED_NOTES = {
    "ps_svchost": "Fewer svchost.exe processes and a little less RAM, but a crash in one service can take down "
                  "the others hosted with it.",
    "cl_standby": "Standby memory is a cache Windows hands out instantly when needed. Clearing it usually makes "
                  "things slower until the cache refills - only useful when diagnosing stutter.",
    "fn_priority": "High priority can starve audio or streaming software on CPUs with few cores.",
    "fn_fso": "Can break alt-tab, overlays or HDR in some setups; borderless/windowed modes are unaffected.",
    "fn_hags": "Supported on GTX 1000 / RX 5000 / Intel Arc and newer with current drivers; some capture "
               "software and older games misbehave with it.",
}
LEVEL_OVERRIDE = {"ps_svchost": "advanced", "cl_standby": "advanced", "fn_priority": "advanced", "fn_fso": "advanced",
                  "fn_hags": "advanced", "cl_wu": "advanced", "cl_do": "advanced", "cl_shader": "advanced",
                  "ps_spooler": "advanced", "ps_search": "advanced", "ps_updaters": "advanced",
                  "ps_tasks_extra": "advanced", "ps_sysmain": "advanced", "pw_hibernate": "advanced",
                  "pw_fastboot": "advanced", "vi_keyboard": "safe", "vi_startdelay": "safe", "ps_kill_now": "safe",
                  "pv_tasks": "safe", "ps_explorer": "safe"}
REQUIRES = {"fn_gpu": ("fortnite",), "fn_fso": ("fortnite",), "fn_hags": ("build19041",),
            "pw_timer_global": ("win11",), "ps_recall": ("win11",), "ps_tablet": ("win10",),
            "ps_nvidia": ("nvidia",), "ps_sysmain": ("ssd_system",)}
SOFT = {"pw_ultimate": ("laptop_heat",), "pw_usb": ("laptop_battery",), "pw_throttle": ("laptop_battery",),
        "pw_hibernate": ("laptop_hibernate",), "ps_sysmain": ("hdd_system",)}
BENEFIT = {
    "ps_svchost": "Typically 30-70 fewer processes after a restart (count them in Benchmark).",
    "pw_ultimate": "Removes CPU idle down-clocking and core parking: steadier clocks, at the cost of power and heat.",
    "pw_usb": "Prevents USB devices from being suspended, which can cause input dropouts on some hardware.",
    "fn_gamedvr": "Frees the GPU video encoder and a little GPU time that background recording uses.",
    "fn_gamemode": "Windows prioritizes the game and holds back update installs and notifications while you play.",
    "fn_gpu": "Guarantees the dedicated GPU on laptops / dual-GPU PCs - can be a very large FPS difference.",
    "ps_bgapps": "Fewer background app processes and wake-ups.",
    "ps_startup_junk": "Shorter sign-in and less RAM used right after boot.",
    "vi_effects": "Less GPU/CPU work in the desktop compositor; mainly noticeable on low-end hardware.",
    "cl_temp": "Frees disk space.", "st_trim_on": "Keeps SSD write speed from degrading.",
}
for _tid, _tw in TWEAKS.items():
    if _tid in EXPERIMENTAL:
        _tw["level"], _tw["rec"], _tw["note"] = "experimental", False, EXPERIMENTAL[_tid]
    elif _tid in LEVEL_OVERRIDE:
        _tw["level"] = LEVEL_OVERRIDE[_tid]
    elif not _tw.get("level"):
        _tw["level"] = "advanced" if "uncommon" in _tw["tags"] else "safe"
    if _tid in ADVANCED_NOTES:
        _tw["note"] = ADVANCED_NOTES[_tid]
    if _tid in REQUIRES:
        _tw["requires"] = tuple(_tw.get("requires", ())) + REQUIRES[_tid]
    if _tid in SOFT:
        _tw["soft"] = tuple(_tw.get("soft", ())) + SOFT[_tid]
    if _tid in BENEFIT and not _tw.get("benefit"):
        _tw["benefit"] = BENEFIT[_tid]
TWEAKS["pw_ultimate"]["group"] = "plan"
TWEAKS["ps_search"]["group"] = TWEAKS["ps_search_off"]["group"] = "wsearch"  # on demand OR disabled, never both
# nw_tcp only restores Windows defaults (nothing to undo) -> one-time repair
TWEAKS["nw_tcp"].update(oneshot=True, desc=TWEAKS["nw_tcp"]["desc"] + " One-time repair: these are Windows' defaults.")
# Advanced, opt-in only: these trade convenience/security-update speed for fewer background processes
for _tid in ("ps_updaters", "ps_tasks_extra", "ps_svchost", "cl_standby"):
    TWEAKS[_tid]["rec"] = False
TWEAKS["ps_tasks_extra"]["warn"] = ("Browsers and Adobe then only update while they are open - open your browser "
                                    "regularly so security updates still arrive.")

LEVEL_TEXT = {
    "safe": "SAFE - minimal risk, uses documented Windows settings, fully reversible.",
    "advanced": "ADVANCED - works as described but has trade-offs you should read first.",
    "experimental": "EXPERIMENTAL - effect depends on hardware and workload and is often not measurable. "
                    "Test with Benchmark before keeping it.",
}
FN_DESC = {
    "fn_ultimate": "Creates (if needed) and activates the Ultimate Performance plan. The previous plan is recorded "
                   "and re-activated on revert; the created plan is deleted.",
    "fn_usb_suspend": "Sets 'USB selective suspend' to Disabled in the active plan (AC and battery). Old values are "
                      "recorded and restored on revert.",
    "fn_hibernate_off": "Runs 'powercfg /hibernate off' (revert: '/hibernate on').",
    "fn_mouse_now": "Applies the new mouse setting to the running session immediately.",
    "fn_disable_tasks": "Disables the listed telemetry scheduled tasks that are enabled; each is re-enabled on revert.",
    "fn_disable_extra_tasks": "Disables the listed updater/telemetry scheduled tasks that are enabled; each is "
                              "re-enabled on revert.",
    "act_temp": "Deletes files older than 2 hours from %TEMP% and Windows\\Temp (files in use are skipped).",
    "act_wu_cache": "Stops Windows Update, empties SoftwareDistribution\\Download, starts it again. Skipped while "
                    "updates are installing or a restart is pending.",
    "act_fn_logs": "Deletes Fortnite's Saved\\Logs and Saved\\Crashes folders.",
    "act_wer": "Deletes queued Windows Error Reporting files and user crash dumps.",
    "act_shaders": "Deletes the DirectX / NVIDIA / AMD shader cache folders.",
    "act_dns": "Runs 'ipconfig /flushdns'.", "act_standby": "Calls NtSetSystemInformation(MemoryPurgeStandbyList).",
    "act_do_cache": "Runs Delete-DeliveryOptimizationCache.",
    "act_kill_bg": "Ends the listed helper processes if they are running (they restart when needed).",
}


def fn_description(fn):
    name = getattr(fn, "__name__", "")
    if name in FN_DESC:
        return FN_DESC[name]
    doc = (getattr(fn, "__doc__", "") or "").strip()
    return " ".join(doc.split()) if doc else name.replace("_", " ")


def fmt_val(v):
    if isinstance(v, bytes):
        return v.hex(" ").upper()[:48]
    if isinstance(v, int) and v > 9:
        return f"{v} (0x{v:X})"
    return repr(v) if isinstance(v, str) else str(v)


def _same(cur, target):
    if isinstance(target, bytes):
        return isinstance(cur, bytes) and cur == target
    if isinstance(target, int) and isinstance(cur, int):
        return (cur & 0xFFFFFFFF) == (target & 0xFFFFFFFF)
    return str(cur) == str(target)


def expand_ops(tw):
    """Resolve DYN ops into concrete ops. -> (ops, problem_text_or_None)"""
    out = []
    for op in tw["ops"]:
        if op[0] == "dyn":
            try:
                out += op[1]()
            except Skip as s:
                return out, str(s)
            except Exception as ex:
                return out, f"could not compute ({ex})"
        else:
            out.append(op)
    return out, None


def change_rows(tw):
    """[(what, current, target)] describing exactly what the tweak changes, with the current live value."""
    ops, problem = expand_ops(tw)
    rows = []
    for op in ops:
        if op[0] == "reg":
            _, hive, path, name, typ, val = op
            ok, _, cur = reg_read(hive, path, name)
            rows.append((f"{hive}\\{path}\\{name}", fmt_val(cur) if ok else "(not set)", fmt_val(val)))
        elif op[0] == "svc":
            st, dl = svc_start_of(op[1])
            cur = "not installed" if st is None else SVC_START_TXT.get(st, st) + (" (delayed)" if dl else "")
            rows.append((f"Service {op[1]} (startup type)", cur, SVC_START_TXT[op[2]]))
        elif op[0] == "cmd":
            rows.append(("Runs: " + " ".join(op[1]), "", "" if op[2] is None else "undo: " + " ".join(op[2])))
        elif op[0] in ("fn", "act"):
            rows.append((fn_description(op[1]), "", ""))
    if problem:
        rows.append(("Note: " + problem, "", ""))
    if not rows:
        rows.append(("Nothing left to change on this PC.", "", ""))
    return rows


def verify_tweak(tw):
    """Re-reads the live settings. -> (status, lines): status active / partial / inactive / unchecked."""
    if tw.get("oneshot"):
        return "unchecked", ["One-time action - nothing stays changed that could be checked."]
    ops, problem = expand_ops(tw)
    good = bad = 0
    lines = []
    for op in ops:
        if op[0] == "reg":
            _, hive, path, name, typ, val = op
            ok, _, cur = reg_read(hive, path, name)
            m = ok and _same(cur, val)
            good, bad = good + m, bad + (not m)
            lines.append(("OK   " if m else "DIFF ") + f"{hive}\\{path}\\{name} = "
                         f"{fmt_val(cur) if ok else '(not set)'}" + ("" if m else f"  (expected {fmt_val(val)})"))
        elif op[0] == "svc":
            st, _ = svc_start_of(op[1])
            if st is None:
                lines.append(f"--   service {op[1]} not installed")
                continue
            m = st >= op[2]
            good, bad = good + m, bad + (not m)
            lines.append(("OK   " if m else "DIFF ") + f"service {op[1]}: {SVC_START_TXT.get(st, st)}")
        else:
            lines.append("--   " + (fn_description(op[1]) if op[0] in ("fn", "act") else " ".join(op[1]))[:120] +
                         "  (not checkable automatically)")
    if problem:
        lines.append("--   " + problem)
    if good == 0 and bad == 0:
        return ("active" if not problem and not lines else "unchecked"), lines or ["Nothing left to change."]
    return ("active" if bad == 0 else "partial" if good else "inactive"), lines


# ---- Startup apps (dynamic) ------------------------------------------------
def list_startup():
    items = []
    srcs = [("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
            ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
            ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run32")]
    for hive, path, sak in srcs:
        for n, v, _ in reg_values(hive, path):
            if n and APP_ID.lower() not in n.lower() and "securityhealth" not in n.lower():
                items.append(_startup_item(hive, sak, n, str(v)))
    folders = [("HKCU", os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")),
               ("HKLM", os.path.join(os.environ.get("ProgramData", ""), r"Microsoft\Windows\Start Menu\Programs\StartUp"))]
    for hive, folder in folders:
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for f in names:
            if f.lower() != "desktop.ini":
                items.append(_startup_item(hive, "StartupFolder", f, os.path.join(folder, f)))
    return items


def _startup_item(hive, sak, name, cmd):
    ok, _, v = reg_read(hive, SA_BASE + "\\" + sak, name)
    enabled = not (ok and isinstance(v, bytes) and len(v) > 0 and (v[0] & 1))
    return dict(id=f"startup|{hive}|{sak}|{name}", hive=hive, sak=sak, name=name, cmd=cmd, enabled=enabled)


def make_startup_tweak(tid):
    parts = tid.split("|", 3)
    if len(parts) != 4 or parts[1] not in ("HKCU", "HKLM") or parts[2] not in ("Run", "Run32", "StartupFolder"):
        return None
    _, hive, sak, name = parts
    return dict(id=tid, cat="startup", title=name, desc=f"Stop '{name}' from launching with Windows.",
                ops=[R(hive, SA_BASE + "\\" + sak, name, b"\x03" + b"\x00" * 11, BIN)], tags=("startup",),
                reboot=True, rec=False, warn=None, oneshot=False, level="safe", admin=hive == "HKLM")


def cat_name(cat):
    return {"startup": "Startup Apps", "services": "Service Manager"}.get(cat) or CATS.get(cat, (cat,))[0]


def get_tweak(tid):
    if tid in TWEAKS:
        return TWEAKS[tid]
    if isinstance(tid, str) and tid.startswith("startup|"):
        return make_startup_tweak(tid)
    if isinstance(tid, str) and tid.startswith("svc|"):
        return make_svc_tweak(tid)
    return None


def order_key(tid):
    try:
        return ORDER.index(tid)
    except ValueError:
        return 10000


# ============================================================================
#  Apply / revert machinery
# ============================================================================
def describe_op(op):
    if op[0] == "reg":
        return f"{op[1]}\\...\\{op[2].rsplit(chr(92), 1)[-1]}\\{op[3]}"
    if op[0] == "svc":
        return f"service {op[1]}"
    if op[0] == "cmd":
        return " ".join(op[1][:4])
    return op[0]


def apply_ops(ops, log):
    entries, ok, fail = [], 0, 0
    for op in ops:
        kind = op[0]
        try:
            if kind == "dyn":
                e, o, f = apply_ops(op[1](), log)
                entries += e
                ok += o
                fail += f
                continue
            if kind == "reg":
                _, hive, path, name, typ, val = op
                existed, t, v = reg_read(hive, path, name)
                reg_write(hive, path, name, typ, val)
                entries.append({"t": "reg", "hive": hive, "path": path, "name": name,
                                "existed": existed, "type": t, "value": enc(v)})
            elif kind == "svc":
                entries += _apply_svc(op, log)
            elif kind == "cmd":
                _, cmd, revert = op
                rc, out = run(cmd)
                if rc != 0:
                    raise RuntimeError(out.strip()[:160] or f"exit code {rc}")
                if revert:
                    entries.append({"t": "cmd", "cmd": revert})
            elif kind == "fn":
                entries += op[1](log) or []
            elif kind == "act":
                op[1](log)
            ok += 1
        except Skip:
            raise
        except Exception as ex:
            fail += 1
            log("warn", f"  {describe_op(op)}: {ex}")
    return entries, ok, fail


def _apply_svc(op, log):
    _, name, target = op
    p = SVC_ROOT + "\\" + name
    ok, _, start = reg_read("HKLM", p, "Start")
    if not ok:
        return []  # service not installed on this PC
    if start in (0, 1) or start >= target:
        return []  # boot/system service (never touched) or already manual/disabled
    ok2, _, delayed = reg_read("HKLM", p, "DelayedAutoStart")
    rc, out = run(["sc", "config", name, "start=", SC_START[target]])
    if rc != 0:
        raise RuntimeError(out.strip().splitlines()[-1][:140] if out.strip() else f"exit {rc}")
    log("info", f"  {name}: {SC_START.get(start, start)} -> {SC_START[target]}")
    rc2, _ = run(["sc", "stop", name], timeout=30)  # best effort: drop the process now (manual ones restart on demand)
    if rc2 == 0:
        log("info", f"  {name}: stopped")
    return [{"t": "svc", "name": name, "start": start, "delayed": int(delayed or 0) if ok2 else 0}]


def revert_entry(e, log):
    t = e.get("t")
    try:
        if t == "reg":
            if e.get("existed"):
                reg_write(e["hive"], e["path"], e["name"], e["type"], dec(e["value"]))
            else:
                reg_delete(e["hive"], e["path"], e["name"])
        elif t == "svc":
            mode = "delayed-auto" if e["start"] == 2 and e.get("delayed") else SC_START.get(e["start"], "demand")
            rc, out = run(["sc", "config", e["name"], "start=", mode])
            if rc != 0:
                log("warn", f"  service {e['name']}: could not restore ({out.strip()[:100]})")
        elif t == "cmd":
            rc, out = run(e["cmd"])
            if rc != 0:
                log("warn", f"  '{' '.join(e['cmd'][:3])}' returned {rc}")
    except Exception as ex:
        log("warn", f"  revert step failed: {ex}")


def entry_key(e):
    t = e.get("t")
    if t == "reg":
        return ("reg", e["hive"], e["path"].lower(), e["name"].lower())
    if t == "svc":
        return ("svc", e["name"].lower())
    return (t, json.dumps(e.get("cmd")))


def create_restore_point():
    key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
    ex, t, v = reg_read("HKLM", key, "SystemRestorePointCreationFrequency")
    try:
        reg_write("HKLM", key, "SystemRestorePointCreationFrequency", DW, 0)  # lift the 24h limit temporarily
    except OSError:
        pass
    drive = (os.environ.get("SystemDrive") or "C:") + "\\"
    ps = (f"try {{ Enable-ComputerRestore -Drive '{drive}' -ErrorAction Stop }} catch {{}}; "
          "Checkpoint-Computer -Description '2Dev 2Weeks - before optimizations' "
          "-RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop")
    rc, out = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps],
                  timeout=600)
    try:
        if ex:
            reg_write("HKLM", key, "SystemRestorePointCreationFrequency", t, v)
        else:
            reg_delete("HKLM", key, "SystemRestorePointCreationFrequency")
    except OSError:
        pass
    if rc == 0:
        return True, "System Restore point created."
    return False, ("Could not create a restore point (System Protection may be off or blocked). "
                   "Continuing - every change is still backed up and revertible.")


def remove_legacy_startup_task():
    """Earlier versions could register a logon task. That feature is gone: delete the task if it exists."""
    if run(["schtasks", "/Query", "/TN", TASK_NAME])[0] == 0:
        run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])


# ============================================================================
#  WORKER  (runs inside the app, on background threads)
# ============================================================================
class Worker:
    def __init__(self):
        self.lock = threading.RLock()
        self.stop_evt = threading.Event()
        self.logs = []
        self.log_seq = 0
        self.job = None
        self.job_seq = 0
        st = load_json(STATE_FILE, {})
        self.state = {"applied": st.get("applied", {}), "live": {k: bool(st.get("live", {}).get(k)) for k in LIVE_KEYS}}
        self.backups = load_json(BACKUP_FILE, {})
        self.timer_on = False
        self.fn_running = False
        self.boosted = set()
        self.deprio = {}
        self.last_purge = 0.0
        self.purges = 0
        self.closed = 0
        self.last_close = 0.0
        self.helper_out = None  # set in the elevated helper: progress goes to this file, nothing is saved
        self.block_hkcu = False

    # ---- logging / persistence
    def log(self, level, msg):
        if self.helper_out:
            try:
                j = self.job or {}
                with open(self.helper_out, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"level": level, "msg": msg,
                                        "job": {k: j.get(k) for k in ("done", "current", "ok", "failed", "skipped",
                                                                      "needs_reboot")}}) + "\n")
            except OSError:
                pass
            return
        with self.lock:
            self.log_seq += 1
            self.logs.append([self.log_seq, time.time(), level, msg])
            if len(self.logs) > 1500:
                del self.logs[:500]
        try:
            if os.path.isfile(LOG_FILE) and os.path.getsize(LOG_FILE) > 1_000_000:
                os.replace(LOG_FILE, LOG_FILE + ".old")
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level}] {msg}\n")
        except OSError:
            pass

    def save(self):
        if self.helper_out:
            return  # the elevated helper never writes the state files - the app merges its result
        with self.lock:
            save_json(STATE_FILE, self.state)
            save_json(BACKUP_FILE, self.backups)

    def start(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        for priv in ("SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege", "SeDebugPrivilege"):
            enable_privilege(priv)
        self.log("info", f"2Dev 2Weeks {VERSION} started (pid {os.getpid()}, admin={is_admin()})")
        threading.Thread(target=stop_old_engine, daemon=True).start()
        threading.Thread(target=remove_legacy_startup_task, daemon=True).start()
        threading.Thread(target=self._monitor_loop, daemon=True).start()

    # ---- commands
    def handle(self, req):
        cmd = req.get("cmd")
        if cmd == "ping":
            return {"ok": True, "pid": os.getpid(), "version": VERSION, "admin": is_admin()}
        if cmd == "status":
            return self.status()
        if cmd == "logs":
            since = int(req.get("since", 0))
            with self.lock:
                return {"ok": True, "logs": [l for l in self.logs if l[0] > since][-400:]}
        if cmd in ("apply", "revert"):
            return self.start_job(cmd, req.get("ids") or [], req)
        if cmd == "live_set":
            key = req.get("key")
            if key not in LIVE_KEYS:
                return {"ok": False, "error": "unknown feature"}
            with self.lock:
                self.state["live"][key] = bool(req.get("value"))
            self.save()
            self.log("info", f"Live Booster: {key} {'ON' if req.get('value') else 'OFF'}")
            self._tick()
            return {"ok": True}
        if cmd == "action":
            name = req.get("name")
            if name == "purge_standby":
                ok = purge_standby_list()
                if ok:
                    self.purges += 1
                return {"ok": ok}
            if name == "flush_dns":
                return {"ok": run(["ipconfig", "/flushdns"])[0] == 0}
            return {"ok": False, "error": "unknown action"}
        return {"ok": False, "error": "unknown command"}

    def status(self):
        try:
            cur_ms = timer_resolution()[2] / 10000.0
        except Exception:
            cur_ms = 0
        with self.lock:
            return {"ok": True, "pid": os.getpid(), "version": VERSION, "admin": is_admin(),
                    "job": dict(self.job) if self.job else None, "log_seq": self.log_seq,
                    "applied": dict(self.state["applied"]), "live": dict(self.state["live"]),
                    "live_info": {"timer_ms": cur_ms, "timer_on": self.timer_on, "fortnite": self.fn_running,
                                  "purges": self.purges, "closed": self.closed, "boosted": len(self.boosted), "deprio": len(self.deprio)}}

    # ---- jobs (apply / revert) run in their own thread: hiding the window never interrupts them
    def start_job(self, kind, ids, opts):
        with self.lock:
            if self.job and self.job.get("state") == "running":
                return {"ok": False, "error": "Another job is already running."}
            ids = [i for i in dict.fromkeys(ids) if isinstance(i, str) and get_tweak(i)]
            if not ids:
                return {"ok": False, "error": "Nothing to do."}
            if kind == "apply":
                ids.sort(key=order_key)
            self.job_seq += 1
            self.job = {"id": self.job_seq, "kind": kind, "state": "running", "done": 0, "total": len(ids),
                        "current": "Starting", "needs_reboot": False, "ok": 0, "failed": 0, "skipped": 0,
                        "started": time.time()}
        threading.Thread(target=self._job_thread, args=(kind, ids, dict(opts)), daemon=False).start()
        return {"ok": True, "job": dict(self.job)}

    def _job_thread(self, kind, ids, opts):
        job = self.job
        items, rp_msg = [], None
        try:
            if not self.helper_out:
                self.log("info", f"=== {'Applying' if kind == 'apply' else 'Reverting'} {len(ids)} item(s) ===")
            if not is_admin() and not self.helper_out:
                elevated = [t for t in ids if needs_admin(get_tweak(t))]
                if elevated:
                    items, rp_msg = self._run_helper(kind, elevated, opts, job)
                    ids = [t for t in ids if t not in elevated]
                    opts = dict(opts, restore_point=False)
            if kind == "apply" and HW.get("deep") is None and ids:
                job["current"] = "Detecting hardware"
                hw_deep()
            if kind == "apply" and opts.get("restore_point"):
                job["current"] = "Creating a System Restore point"
                self.log("info", "Creating a System Restore point (can take a minute)...")
                ok, msg = create_restore_point()
                rp_msg = msg
                self.log("ok" if ok else "warn", msg)
            for tid in ids:
                tw = get_tweak(tid)
                job["current"] = tw["title"]
                self.log("info", ("Applying: " if kind == "apply" else "Reverting: ") + tw["title"])
                self._why = ""
                try:
                    res = self._apply_one(tw) if kind == "apply" else self._revert_one(tw)
                except Exception as ex:
                    res = "failed"
                    self._why = str(ex)
                    self.log("err", f"  failed: {ex}")
                items.append({"id": tid, "title": tw["title"], "result": res, "why": self._why[:200]})
                job[res] += 1
                if res == "ok":
                    self.log("ok", "  done")
                    if tw.get("reboot"):
                        job["needs_reboot"] = True
                job["done"] += 1
            self.save()
        except Exception:
            self.log("err", traceback.format_exc().strip().splitlines()[-1])
        finally:
            self.last_items, self.last_rp = items, rp_msg
            if not self.helper_out:  # the helper only reports; the app finishes the job and writes history
                job["current"] = ""
                job["finished"] = time.time()
                job["state"] = "done"
                self.log("ok" if not job["failed"] else "warn",
                         f"=== Finished: {job['ok']} done, {job['skipped']} skipped, {job['failed']} failed ===")
                try:
                    hist = load_json(HISTORY_FILE, [])
                    hist.append({"ts": job["started"], "end": job["finished"], "kind": kind, "items": items,
                                 "ok": job["ok"], "skipped": job["skipped"], "failed": job["failed"],
                                 "reboot": job["needs_reboot"], "restore_point": rp_msg})
                    save_json(HISTORY_FILE, hist[-300:])
                except Exception:
                    pass

    # ---- elevated helper: Windows can't raise an existing process to admin, so admin work runs in a short-lived
    # hidden elevated copy (UAC prompt). It applies only the given tweaks, reports back through a file and exits.
    def _run_helper(self, kind, ids, opts, job):
        token = os.urandom(12).hex()
        hdir = os.path.join(DATA_DIR, "helper")
        os.makedirs(hdir, exist_ok=True)
        for f in os.listdir(hdir):  # leftovers of earlier runs
            try:
                if time.time() - os.path.getmtime(os.path.join(hdir, f)) > 3600:
                    os.remove(os.path.join(hdir, f))
            except OSError:
                pass
        base = os.path.join(hdir, token)
        try:
            user = os.getlogin()
        except OSError:
            user = os.environ.get("USERNAME", "")
        save_json(base + ".job.json", {"token": token, "kind": kind, "ids": ids, "user": user, "ui_pid": os.getpid(),
                                       "restore_point": bool(opts.get("restore_point")), "created": time.time(),
                                       "hw": HW.get("deep")})
        job["current"] = "Waiting for administrator permission"
        self.log("info", f"Asking Windows for administrator permission for {len(ids)} item(s)...")
        handle, err = run_elevated(["--2d2w-admin-helper", token])
        if not handle:
            for p in (base + ".job.json",):
                try:
                    os.remove(p)
                except OSError:
                    pass
            why = ("administrator permission was declined" if err == "declined"
                   else f"the admin helper {err}")
            self.log("warn", f"{why[0].upper()}{why[1:]} - {len(ids)} item(s) that need it were skipped.")
            items = []
            for t in ids:
                items.append({"id": t, "title": get_tweak(t)["title"], "result": "skipped", "why": why})
                job["skipped"] += 1
                job["done"] += 1
            return items, None
        self.log("ok", "Permission granted - applying with administrator rights" if kind == "apply"
                 else "Permission granted - reverting with administrator rights")
        base_counts = {k: job[k] for k in ("done", "ok", "failed", "skipped")}
        prog, pos = base + ".progress.jsonl", 0
        try:
            while True:
                finished = k32.WaitForSingleObject(handle, 300) == 0
                try:
                    with open(prog, "r", encoding="utf-8") as f:
                        f.seek(pos)
                        chunk = f.read()
                        if chunk.endswith("\n") or finished:
                            pos += len(chunk.encode("utf-8"))
                        else:
                            chunk = chunk[:chunk.rfind("\n") + 1]
                            pos += len(chunk.encode("utf-8"))
                    for line in chunk.splitlines():
                        try:
                            m = json.loads(line)
                        except ValueError:
                            continue
                        self.log(m.get("level", "info"), m.get("msg", ""))
                        hj = m.get("job") or {}
                        for k in base_counts:
                            if isinstance(hj.get(k), int):
                                job[k] = base_counts[k] + hj[k]
                        if hj.get("current"):
                            job["current"] = hj["current"]
                        if hj.get("needs_reboot"):
                            job["needs_reboot"] = True
                except OSError:
                    pass
                if finished:
                    break
        finally:
            k32.CloseHandle(handle)
        res = load_json(base + ".result.json", None)
        for p in (base + ".job.json", prog, base + ".result.json"):
            try:
                os.remove(p)
            except OSError:
                pass
        if not isinstance(res, dict) or res.get("token") != token:
            self.log("err", "The admin helper ended without a result - nothing it may have changed was recorded. "
                            "Check the Restore page and the log.")
            items = [{"id": t, "title": get_tweak(t)["title"], "result": "failed", "why": "admin helper gave no result"}
                     for t in ids]
            job.update({k: base_counts[k] for k in base_counts})
            job["failed"] += len(ids)
            job["done"] += len(ids)
            return items, None
        with self.lock:  # adopt what the helper did: applied list + original values for later revert
            for t in ids:
                if t in res.get("applied", {}):
                    self.state["applied"][t] = res["applied"][t]
                    if t in res.get("backups", {}):
                        self.backups[t] = res["backups"][t]
                else:
                    self.state["applied"].pop(t, None)
                    self.backups.pop(t, None)
        self.save()
        items = res.get("items") or []
        job.update({k: base_counts[k] + sum(1 for i in items if i.get("result") == k) for k in ("ok", "failed",
                                                                                              "skipped")})
        job["done"] = base_counts["done"] + len(ids)
        if any(i.get("result") == "ok" and get_tweak(i["id"]) and get_tweak(i["id"]).get("reboot") for i in items):
            job["needs_reboot"] = True
        return items, res.get("restore_point")

    def _touches_hkcu(self, tw, entries=None):
        ops = entries if entries is not None else expand_ops(tw)[0]
        for op in ops:
            if (isinstance(op, dict) and str(op.get("hive", "")).upper() == "HKCU") or \
                    (isinstance(op, (tuple, list)) and len(op) > 1 and op[0] == "reg" and op[1] == "HKCU"):
                return True
        return False

    def _skip(self, why):
        self._why = why
        self.log("warn", f"  skipped - {why}")
        return "skipped"

    def _apply_one(self, tw):
        ok_c, reason, _ = compat(tw)
        if not ok_c:
            return self._skip(f"not supported on this PC: {reason}")
        if needs_admin(tw) and not is_admin():
            return self._skip("needs administrator rights (run the app as administrator)")
        if self.block_hkcu and self._touches_hkcu(tw):
            return self._skip("the administrator account is a different user, so your personal settings can't be "
                              "changed from it - run the app as administrator on your own account")
        grp = tw.get("group")
        if grp:
            with self.lock:
                other = [t for t in self.state["applied"]
                         if t != tw["id"] and (get_tweak(t) or {}).get("group") == grp]
            if other:
                return self._skip(f"'{get_tweak(other[0])['title']}' is applied - revert it first "
                                  "(only one of these at a time)")
        try:
            entries, ok, fail = apply_ops(tw["ops"], self.log)
        except Skip as s:
            return self._skip(str(s))
        if ok == 0 and fail > 0:
            self._why = "every step failed - see the log"
            return "failed"
        if tw.get("oneshot"):
            return "ok"
        with self.lock:
            tid = tw["id"]
            if tid not in self.backups:
                self.backups[tid] = entries
            else:  # re-apply: keep the ORIGINAL values, only add new ones
                known = {entry_key(e) for e in self.backups[tid]}
                self.backups[tid] += [e for e in entries if entry_key(e) not in known]
            self.state["applied"][tid] = time.time()
        self.save()
        return "ok"

    def _revert_one(self, tw):
        tid = tw["id"]
        with self.lock:
            entries = self.backups.get(tid)
            applied = tid in self.state["applied"]
        if entries is None and not applied:
            self.log("warn", "  not applied - nothing to revert")
            return "skipped"
        if self.block_hkcu and self._touches_hkcu(tw, entries or []):
            return self._skip("the administrator account is a different user - revert it from your own account")
        for e in reversed(entries or []):
            revert_entry(e, self.log)
        with self.lock:
            self.backups.pop(tid, None)
            self.state["applied"].pop(tid, None)
        self.save()
        return "ok"

    # ---- Live Booster
    def _monitor_loop(self):
        if self.state["live"].get("timer"):
            self._tick()
        while not self.stop_evt.wait(2.0):
            try:
                self._tick()
            except Exception as ex:
                self.log("warn", f"monitor: {ex}")

    def _tick(self):
        live = self.state["live"]
        if live.get("timer") and not self.timer_on:
            try:
                set_timer_resolution(True)
                self.timer_on = True
                self.log("ok", f"Timer resolution set to {timer_resolution()[2] / 10000:.2f} ms")
            except Exception as ex:
                self.log("warn", f"timer resolution: {ex}")
        elif not live.get("timer") and self.timer_on:
            set_timer_resolution(False)
            self.timer_on = False
        if not (live.get("fn_boost") or live.get("bg_deprio") or live.get("standby") or live.get("bg_close")):
            self._restore_deprio()
            self.fn_running = False
            self.boosted.clear()
            return
        procs = list_processes()
        fn = [p for p in procs if p[2].lower() == FN_EXE.lower()]
        running = bool(fn)
        if running != self.fn_running:
            self.log("info", "Fortnite detected - boosting" if running else "Fortnite closed - restoring")
            if not running:
                self.boosted.clear()
        self.fn_running = running
        if running and live.get("fn_boost"):
            for pid, _, _ in fn:
                if pid not in self.boosted:
                    cur = get_priority(pid)
                    if cur in (NORMAL_PRIORITY, ABOVE_NORMAL_PRIORITY, 0) and set_priority(pid, HIGH_PRIORITY):
                        self.log("ok", f"Fortnite (pid {pid}) set to High priority")
                    self.boosted.add(pid)
        if running and live.get("bg_deprio"):
            for pid, _, name in procs:
                if name.lower() in BG_HOGS and pid not in self.deprio:
                    cur = get_priority(pid)
                    if cur == NORMAL_PRIORITY and set_priority(pid, BELOW_NORMAL_PRIORITY):
                        self.deprio[pid] = cur
                    else:
                        self.deprio[pid] = 0
        if (not running or not live.get("bg_deprio")) and self.deprio:
            self._restore_deprio()
        if running and live.get("bg_close") and time.time() - self.last_close > 5:
            self.last_close = time.time()
            kill = {e.lower() for e in KILL_NOW}
            for pid, _, name in procs:
                if name.lower() in kill and run(["taskkill", "/F", "/PID", str(pid)], timeout=10)[0] == 0:
                    self.closed += 1
                    self.log("info", f"Closed {name} while gaming")
        if running and live.get("standby") and time.time() - self.last_purge > 30:
            ml = memory_lists()
            if ml and ml[0] < 1024 ** 3 and ml[1] > 1024 ** 3:
                if purge_standby_list():
                    self.purges += 1
                    self.log("ok", f"Standby list purged (free was {fmt_bytes(ml[0])})")
                self.last_purge = time.time()

    def _restore_deprio(self):
        for pid, old in list(self.deprio.items()):
            if old:
                set_priority(pid, old)
        self.deprio.clear()

    def _cleanup_live(self):
        try:
            if self.timer_on:
                set_timer_resolution(False)
            self._restore_deprio()
        except Exception:
            pass


def stop_old_engine():
    """Older versions ran a separate engine process. If one is still alive, ask it to stop (no new process)."""
    try:
        with socket.create_connection(("127.0.0.1", OLD_ENGINE_PORT), timeout=1.5) as c:
            c.sendall(b'{"cmd": "shutdown"}\n')
            c.recv(4096)
    except Exception:
        pass


# ============================================================================
#  UI  -  customtkinter, dark purple galaxy theme
# ============================================================================
BG = "#07040e"
SIDEBAR = "#09051a"
CARD = "#130c24"
CARD_H = "#1b1133"
INSET = "#0b0617"
BORDER = "#261a42"
BORDER_H = "#7c55d6"
TEXT = "#f4efff"
MUTED = "#a99dc9"
DIM = "#6b5f8f"
ACCENT = "#a855f7"
ACCENT_H = "#c084fc"
VIOLET = "#8b3dff"
PINK = "#ec4899"
INDIGO = "#6366f1"
CYAN = "#67e8f9"
ACCENT_DEEP = "#2b1650"
OK = "#34d399"
WARN = "#fbbf24"
BAD = "#fb7185"
TRACK_OFF = "#2a2045"
EXP = "#c4a5fc"
CREDIT = "0x2dev"

CHIPS = {
    "common": ("#1d1631", MUTED, "COMMON"), "uncommon": ("#2b1650", ACCENT_H, "UNCOMMON"),
    "reboot": ("#2d2210", WARN, "RESTART"), "applied": ("#0d2b22", OK, "APPLIED"),
    "rec": ("#2b1650", ACCENT_H, "★ RECOMMENDED"), "oneshot": ("#1a1d45", "#a5b4fc", "ONE-TIME"),
    "startup": ("#1d1631", MUTED, "STARTUP"), "disabled": ("#2e1320", BAD, "ALREADY DISABLED"),
    "safe": ("#0d2b22", OK, "SAFE"), "advanced": ("#2d2210", WARN, "ADVANCED"),
    "experimental": ("#2a1640", EXP, "EXPERIMENTAL"), "na": ("#2e1320", BAD, "NOT SUPPORTED"),
}

NAV = [("home", "Home", ""), "OPTIMIZE",
       ("fortnite", "Fortnite", ""), ("power", "Power & CPU", ""),
       ("procs", "Processes & Services", ""), ("network", "Network & Latency", ""),
       ("visual", "Visuals & Input", ""), ("privacy", "Privacy & Background", ""),
       ("cleanup", "Storage & Cleanup", ""), ("startup", "Startup Apps", ""), "BOOST & TOOLS",
       ("live", "Live Booster", ""), ("system", "System Tools", ""), "FINISH",
       ("apply", "Apply", ""), ("restore", "Restore", "")]

TILE_INFO = {
    "startup": "Choose what launches with Windows - same switch as Task Manager.",
    "live": "Real-time boosts that run while you play. No restart needed.",
    "system": "Deep analysis, processes, services, benchmark, repair and history.",
    "apply": "Review your selection and apply it in one go.",
    "restore": "Every change saved its original value. Undo anything, any time.",
}
TILE_COLORS = {"fortnite": ACCENT_H, "power": PINK, "procs": INDIGO, "network": CYAN, "visual": "#f0abfc",
               "privacy": "#a5b4fc", "cleanup": OK, "startup": WARN, "live": PINK, "system": CYAN,
               "apply": ACCENT_H, "restore": "#a5b4fc"}

BOLT = [(0.56, 0.0), (0.0, 0.58), (0.40, 0.58), (0.20, 1.0), (1.0, 0.36), (0.58, 0.36), (0.88, 0.0)]

_S = 1.0


def px(v):
    """Logical -> physical pixels (only for raw canvas drawing; customtkinter scales its own widgets)."""
    return int(round(v * _S))


def hex2rgb(h):
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def lerp_color(a, b, t):
    t = 0.0 if t < 0 else 1.0 if t > 1 else t
    (r1, g1, b1), (r2, g2, b2) = hex2rgb(a), hex2rgb(b)
    return "#%02x%02x%02x" % (int(r1 + (r2 - r1) * t), int(g1 + (g2 - g1) * t), int(b1 + (b2 - b1) * t))


def ease_out(t):
    return 1 - (1 - t) ** 3


def ease_in_out(t):
    return 4 * t * t * t if t < 0.5 else 1 - (-2 * t + 2) ** 3 / 2


def ease_out_back(t):
    c1 = 1.70158
    return 1 + (c1 + 1) * (t - 1) ** 3 + c1 * (t - 1) ** 2


_RR_N = 5


def rr_points(x1, y1, x2, y2, r):
    r = max(0.0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    if r < 1:
        return [x1, y1, x2, y1, x2, y2, x1, y2]
    pts = []
    for cx, cy, a0 in ((x2 - r, y1 + r, -90), (x2 - r, y2 - r, 0), (x1 + r, y2 - r, 90), (x1 + r, y1 + r, 180)):
        for k in range(_RR_N + 1):
            a = math.radians(a0 + 90 * k / _RR_N)
            pts += [cx + r * math.cos(a), cy + r * math.sin(a)]
    return pts


def round_rect(c, x1, y1, x2, y2, r, **kw):
    kw.pop("smooth", None)
    return c.create_polygon(rr_points(x1, y1, x2, y2, r), **kw)


def draw_bolt(c, x, y, w, h, fill, outline="", width=0, tags=()):
    pts = []
    for a, b in BOLT:
        pts += [x + a * w, y + b * h]
    return c.create_polygon(pts, fill=fill, outline=outline, width=width, tags=tags)


class _Rng:
    """Tiny deterministic random generator (xorshift) - the sky looks the same every launch."""

    def __init__(self, seed):
        self.s = (seed * 2654435761) & 0xFFFFFFFF or 1

    def __call__(self):
        s = self.s
        s ^= (s << 13) & 0xFFFFFFFF
        s ^= s >> 17
        s ^= (s << 5) & 0xFFFFFFFF
        self.s = s
        return s / 4294967296.0


def write_app_icon():
    """Window icon (purple gradient tile + white bolt) written as a 32-bit .ico - no image libraries needed."""
    path = os.path.join(DATA_DIR, "app_icon.ico")
    if os.path.isfile(path):
        return path
    size, ss = 32, 4
    poly = [(a * 0.56 + 0.22, b * 0.66 + 0.17) for a, b in BOLT]

    def inside(x, y):
        n, j, res = len(poly), len(poly) - 1, False
        for i in range(n):
            xi, yi = poly[i]
            xj, yj = poly[j]
            if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi + 1e-9) + xi:
                res = not res
            j = i
        return res

    def tile_alpha(u, v):
        r = 0.22
        dx = max(r - u, 0, u - (1 - r))
        dy = max(r - v, 0, v - (1 - r))
        return 1.0 if dx * dx + dy * dy <= r * r else 0.0
    c1, c2 = hex2rgb("#6d28d9"), hex2rgb("#db2777")
    rows = []
    for yy in range(size - 1, -1, -1):  # BMP rows go bottom-up
        row = bytearray()
        for xx in range(size):
            a = cov = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    u, v = (xx + (sx + 0.5) / ss) / size, (yy + (sy + 0.5) / ss) / size
                    a += tile_alpha(u, v)
                    cov += 1.0 if inside(u, v) else 0.0
            a /= ss * ss
            cov /= ss * ss
            t = (xx + yy) / (2.0 * size)
            base = [c1[i] + (c2[i] - c1[i]) * t for i in range(3)]
            col = [int(base[i] + (255 - base[i]) * cov) for i in range(3)]
            row += bytes((col[2], col[1], col[0], int(255 * a)))
        rows.append(bytes(row))
    pixels = b"".join(rows)
    mask = b"\x00" * (size * 4 * size // 32 * 1)  # 1-bit AND mask, rows padded to 32 bits
    bih = (40).to_bytes(4, "little") + size.to_bytes(4, "little") + (size * 2).to_bytes(4, "little") + \
        (1).to_bytes(2, "little") + (32).to_bytes(2, "little") + b"\x00" * 4 + \
        (len(pixels) + len(mask)).to_bytes(4, "little") + b"\x00" * 16
    img = bih + pixels + mask
    head = (0).to_bytes(2, "little") + (1).to_bytes(2, "little") + (1).to_bytes(2, "little")
    entry = bytes((size, size, 0, 0)) + (1).to_bytes(2, "little") + (32).to_bytes(2, "little") + \
        len(img).to_bytes(4, "little") + (22).to_bytes(4, "little")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(path, "wb") as f:
            f.write(head + entry + img)
        return path
    except OSError:
        return None


def set_window_icon(win):
    path = getattr(APP, "icon_path", None) if APP else None
    if path:
        # customtkinter puts its own icon on new windows after ~200 ms; set ours after that
        win.after(260, lambda: _safe(lambda: win.iconbitmap(path)))


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None


def dark_titlebar(win, color=SIDEBAR):
    try:
        win.update_idletasks()
        hwnd = u32.GetParent(win.winfo_id())
        dwm = ctypes.WinDLL("dwmapi")
        on = ctypes.c_int(1)
        if dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 20, ctypes.byref(on), 4) != 0:
            dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 19, ctypes.byref(on), 4)
        r, g, b = hex2rgb(color)
        col = ctypes.c_int(r | (g << 8) | (b << 16))
        dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 35, ctypes.byref(col), 4)  # caption color (Win11)
    except Exception:
        pass


# ---------------------------------------------------------------------------------------------- animation engine
def due(obj, key, now, hz=30.0):
    """True at most `hz` times a second - slow colour fades don't need every frame of a 144 Hz screen."""
    if now >= getattr(obj, key, 0.0):
        setattr(obj, key, now + 1.0 / hz)
        return True
    return False


def display_hz():
    try:
        dc = ctypes.windll.user32.GetDC(0)
        hz = ctypes.windll.gdi32.GetDeviceCaps(dc, 116)
        ctypes.windll.user32.ReleaseDC(0, dc)
        return max(60, min(240, int(hz))) if hz and hz > 1 else 60
    except Exception:
        return 60


class Ticker:
    """One shared loop for every animation, paced to the monitor's refresh rate (60-240 Hz): tweens (animate)
    and continuous loops (add_loop). Pieces repaint their own small area right after they run."""

    def __init__(self, root):
        self.root = root
        self.anims = {}
        self.loops = {}
        self.running = False
        self.last = time.perf_counter()
        self.hz = display_hz()
        self.interval = 1.0 / self.hz
        self.next_t = 0.0
        self.frames, self.fps, self._fps_t = 0, 0.0, time.perf_counter()

    def animate(self, key, dur, step, ease=ease_out, done=None, delay=0.0):
        self.anims[key] = [time.perf_counter() + delay, max(0.001, dur), step, ease, done]
        self._kick()

    def cancel(self, key):
        self.anims.pop(key, None)

    def add_loop(self, key, fn):
        """fn(now, dt) is called every frame until it returns False."""
        self.loops[key] = fn
        self._kick()

    def _kick(self):
        if not self.running:
            self.running = True
            self.last = self.next_t = time.perf_counter()
            self.root.after(1, self._tick)

    def _tick(self):
        now = time.perf_counter()
        dt = min(0.1, now - self.last)
        self.last = now
        self.frames += 1
        if now - self._fps_t >= 0.5:
            self.fps = self.frames / (now - self._fps_t)
            self.frames, self._fps_t = 0, now
        ran = bool(self.anims)
        for key, a in list(self.anims.items()):
            t0, dur, step, ease, done = a
            if now < t0:
                continue
            p = min(1.0, (now - t0) / dur)
            try:
                step(ease(p))
            except Exception:
                self.anims.pop(key, None)
                continue
            if p >= 1.0:
                if self.anims.get(key) is a:
                    self.anims.pop(key, None)
                if done:
                    _safe(done)
        if ran:
            _safe(self.root.update_idletasks)
        for key, fn in list(self.loops.items()):
            try:
                keep = fn(now, dt)
            except Exception:
                keep = False
            if keep is False and self.loops.get(key) is fn:
                self.loops.pop(key, None)
        if self.anims or self.loops:
            t = time.perf_counter()
            self.next_t += self.interval
            if self.next_t < t:
                self.next_t = t
            self.root.after(max(1, int((self.next_t - t) * 1000)), self._tick)
        else:
            self.running = False


# ---------------------------------------------------------------------------------------------- galaxy sky
class GalaxyArt:
    """The galaxy backdrop: nebula clouds, a spiral galaxy and thousands of stars painted once (procedurally, in
    small slices between frames) into one photo image that every page shares, and cached on disk so later launches
    load it instantly. Tk draws an image almost for free, so the sky costs nothing per frame."""
    VERSION = 3

    def __init__(self, app):
        self.app = app
        tk = app.root.tk
        sw, sh = app.root.winfo_screenwidth(), app.root.winfo_screenheight()
        self.dims = {"page": (sw + 64, sh + 420)}  # one backdrop for the whole window (sidebar + pages)
        self.img = {k: tk.call("image", "create", "photo", "-width", w, "-height", h) for k, (w, h) in self.dims.items()}
        self.ready = {k: False for k in self.dims}
        self.jobs = []

    def ih(self, kind):
        return self.dims[kind][1]

    def start(self):
        todo = []
        for kind, (w, h) in self.dims.items():
            hw, hh = (w + 1) // 2, (h + 1) // 2
            path = os.path.join(DATA_DIR, f"galaxy_{kind}_{hw}x{hh}_v{self.VERSION}.ppm")
            if os.path.isfile(path):
                self._reveal(kind, path)
            else:
                todo.append((kind, galaxy_painter(hw, hh, 7 if kind == "page" else 9, kind, path)))
        R = px(72)
        path = os.path.join(DATA_DIR, f"planet_{R}_v{self.VERSION + 1}.png")
        if os.path.isfile(path):
            self.planet_file = path
        else:
            todo.append(("planet", planet_painter(R, path)))
        if not todo:
            return
        self.done = []

        def work():
            old = sys.getswitchinterval()
            sys.setswitchinterval(0.001)  # hand the UI thread the GIL quickly while painting
            try:
                for kind, gen in todo:
                    out = None
                    try:
                        for out in gen:
                            pass
                    except Exception:
                        out = None
                    if out:
                        self.done.append((kind, out))
            finally:
                sys.setswitchinterval(old)
        self.worker = threading.Thread(target=work, daemon=True)
        self.worker.start()
        self.app.ticker.add_loop("galaxy_poll", self._poll)

    planet_file = None

    def _poll(self, now, dt):
        while self.done:
            kind, path = self.done.pop(0)
            if kind == "planet":
                self.planet_file = path
                home = self.app.pages.get("home")
                if home:
                    home.planet.use_image(path, self, home.sc.sky)
            else:
                self._reveal(kind, path)
        return bool(self.done) or self.worker.is_alive()

    def _reveal(self, kind, path):
        tk = self.app.root.tk
        try:
            half = tk.call("image", "create", "photo", "-file", path)
        except Exception:
            return
        try:
            tk.call(self.img[kind], "copy", half, "-zoom", 2, 2)  # shown in one go - no stripes, no flicker
        finally:
            _safe(lambda: tk.call("image", "delete", half))
        self.ready[kind] = True
        self.app.flush()


def galaxy_painter(w, h, seed, kind, path):
    """Generator: paints the galaxy one row per step (yields None), writes a PPM and finally yields its path."""
    rnd = _Rng(seed)
    exp, sqrt, atan2, log, cos = math.exp, math.sqrt, math.atan2, math.log, math.cos
    if kind == "page":
        top, bot = (12, 6, 28), (5, 3, 11)
        blobs = [(0.84, 0.16, 0.36, 0.30, (124, 58, 237), 0.62), (0.12, 0.82, 0.32, 0.26, (219, 39, 119), 0.46),
                 (0.55, 0.52, 0.40, 0.22, (79, 70, 229), 0.40), (0.04, 0.08, 0.24, 0.22, (162, 28, 175), 0.38),
                 (0.97, 0.72, 0.24, 0.30, (34, 211, 238), 0.16), (0.42, 0.20, 0.22, 0.12, (192, 132, 252), 0.22),
                 (0.68, 0.92, 0.30, 0.14, (168, 85, 247), 0.30)]
        nstars, galaxy = int(w * h / 160), (0.30, 0.80, 0.105)
    else:
        top, bot = (20, 11, 46), (6, 3, 13)
        blobs = [(0.1, 0.05, 0.9, 0.16, (124, 58, 237), 0.42), (0.9, 0.62, 0.8, 0.22, (219, 39, 119), 0.18),
                 (0.3, 0.95, 0.9, 0.18, (79, 70, 229), 0.24)]
        nstars, galaxy = int(w * h / 210), None
    octs = []
    for gw, amp in ((6, 0.52), (15, 0.30), (38, 0.18)):
        gh = max(2, int(gw * h / max(1, w)) + 1)
        g = [[rnd() for _ in range(gw + 2)] for _ in range(gh + 2)]
        xs = [x * gw / w for x in range(w)]
        xi = [int(v) for v in xs]
        xf = [v - int(v) for v in xs]
        octs.append((g, gh, xi, [f * f * (3 - 2 * f) for f in xf], amp))
    gxs = [[exp(-(((x / w) - b[0]) / b[2]) ** 2) for x in range(w)] for b in blobs]
    dith = [(rnd() - 0.5) * 2.4 for _ in range(w + 131)]
    rows = []
    for y in range(h):
        fy = y / h
        n = [0.0] * w
        for g, gh, xi, xf, amp in octs:
            v = fy * gh
            yi = int(v)
            yf = v - yi
            yf = yf * yf * (3 - 2 * yf)
            r0, r1 = g[yi], g[yi + 1]
            row = [a + (b - a) * yf for a, b in zip(r0, r1)]
            n = [nn + amp * (row[i] + (row[i + 1] - row[i]) * f) for nn, i, f in zip(n, xi, xf)]
        cl = [v * v * 2.1 for v in n]
        R = [top[0] + (bot[0] - top[0]) * fy] * w
        G = [top[1] + (bot[1] - top[1]) * fy] * w
        B = [top[2] + (bot[2] - top[2]) * fy] * w
        for (cx, cy, rx, ry, (cr, cg, cb), s), gx in zip(blobs, gxs):
            a = s * exp(-((fy - cy) / ry) ** 2)
            if a < 0.004:
                continue
            I = [a * u * c for u, c in zip(gx, cl)]
            R = [p + cr * i for p, i in zip(R, I)]
            G = [p + cg * i for p, i in zip(G, I)]
            B = [p + cb * i for p, i in zip(B, I)]
        o = (y * 53) % 131
        d = dith[o:o + w]
        line = bytearray(w * 3)
        line[0::3] = bytes(255 if v > 254 else int(v + e) if v + e > 0 else 0 for v, e in zip(R, d))
        line[1::3] = bytes(255 if v > 254 else int(v + e) if v + e > 0 else 0 for v, e in zip(G, d))
        line[2::3] = bytes(255 if v > 254 else int(v + e) if v + e > 0 else 0 for v, e in zip(B, d))
        rows.append(line)
        yield None

    def add(x, y, col, k):
        if 0 <= x < w and 0 <= y < h:
            ln, i = rows[y], x * 3
            ln[i] = min(255, ln[i] + int(col[0] * k))
            ln[i + 1] = min(255, ln[i + 1] + int(col[1] * k))
            ln[i + 2] = min(255, ln[i + 2] + int(col[2] * k))
    if galaxy:
        gcx, gcy, gr = galaxy[0] * w, galaxy[1] * h, galaxy[2] * w
        tilt, ca, sa = 0.42, cos(0.5), math.sin(0.5)
        for y in range(max(0, int(gcy - gr)), min(h, int(gcy + gr))):
            for x in range(max(0, int(gcx - gr * 1.3)), min(w, int(gcx + gr * 1.3))):
                dx, dy = x - gcx, y - gcy
                rx_, ry_ = (dx * ca + dy * sa), (-dx * sa + dy * ca) / tilt
                r = sqrt(rx_ * rx_ + ry_ * ry_) / gr
                if r > 1.25:
                    continue
                th = atan2(ry_, rx_)
                arm = (0.5 + 0.5 * cos(2 * th - 5.2 * log(r + 0.06))) ** 3
                k = arm * exp(-r * 2.6) * 0.95 + exp(-(r / 0.07) ** 2) * 1.5 + exp(-r * 5) * 0.25
                if k > 0.01:
                    add(x, y, (176, 140, 255) if r > 0.12 else (255, 228, 246), min(1.6, k))
            yield None
    pal = ((255, 255, 255), (233, 220, 255), (245, 208, 254), (199, 210, 254), (165, 243, 252), (255, 236, 210))
    for i in range(nstars):
        x, y = int(rnd() * w), int(rnd() * h)
        b = rnd() ** 2.4
        col = pal[int(rnd() * len(pal))]
        add(x, y, col, 0.25 + 0.75 * b)
        if b > 0.45:
            for ax, ay in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                add(x + ax, y + ay, col, 0.38 * b)
        if b > 0.82:
            for ax, ay in ((2, 0), (-2, 0), (0, 2), (0, -2)):
                add(x + ax, y + ay, col, 0.18 * b)
        if i % 400 == 0:
            yield None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(b"P6\n%d %d\n255\n" % (w, h))
            for ln in rows:
                f.write(ln)
        os.replace(tmp, path)
    except OSError:
        return
    yield path


def write_png(path, w, h, rows):
    """Minimal RGBA PNG writer (rows: bytes of w*4) - Tk shows PNG alpha natively."""
    def chunk(t, d):
        return len(d).to_bytes(4, "big") + t + d + (zlib.crc32(t + d) & 0xFFFFFFFF).to_bytes(4, "big")
    raw = b"".join(b"\x00" + bytes(r) for r in rows)
    data = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", w.to_bytes(4, "big") + h.to_bytes(4, "big") + bytes([8, 6, 0, 0, 0]))
            + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b""))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "wb") as f:
        f.write(data)
    os.replace(path + ".tmp", path)


def planet_painter(R, path):
    """Generator: a lit, banded gas giant with its ring (back half behind the disc, front half over it), rim
    light, a specular glint and a soft violet atmosphere - one RGBA image."""
    sqrt, exp, sin, atan2 = math.sqrt, math.exp, math.sin, math.atan2
    W, H = int(R * 4.3) + 2, int(R * 3.0) + 2
    cx, cy = W / 2, H / 2
    lx, ly, lz = -0.52, -0.6, 0.6
    ln = sqrt(lx * lx + ly * ly + lz * lz)
    lx, ly, lz = lx / ln, ly / ln, lz / ln
    stops = ((14, 6, 34), (46, 14, 102), (91, 33, 182), (139, 92, 246), (196, 181, 253), (245, 236, 255))
    RA, RB = 1.95, 0.46

    def ramp(t):
        t = max(0.0, min(0.999, t)) * (len(stops) - 1)
        i = int(t)
        f = t - i
        a, b = stops[i], stops[i + 1]
        return a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f

    def over(dst, src):  # premultiplied "src over dst"; colours are (r, g, b, a) with r..b already * a
        k = 1 - src[3]
        return (src[0] + dst[0] * k, src[1] + dst[1] * k, src[2] + dst[2] * k, src[3] + dst[3] * k)

    def ring_px(dx, dy):
        e = sqrt((dx / RA) ** 2 + (dy / RB) ** 2)
        a = 0.0
        for ce, wd, st in ((1.0, 0.055, 0.95), (0.9, 0.03, 0.55), (0.8, 0.02, 0.35)):
            a = max(a, st * max(0.0, 1 - abs(e - ce) / wd) ** 0.8)
        if a <= 0.01:
            return None
        ang = atan2(dy / RB, dx / RA)
        t = 0.5 + 0.5 * sin(ang * 1.0 + 0.6)
        r, g, b = 109 + 120 * t, 40 + 170 * t, 217 + 37 * t
        return (r * a, g * a, b * a, a)
    rows = []
    for y in range(H):
        row = bytearray(W * 4)
        dy = (y + 0.5 - cy) / R
        for x in range(W):
            dx = (x + 0.5 - cx) / R
            d2 = dx * dx + dy * dy
            d = sqrt(d2)
            ga = 0.6 * exp(-(d - 1) * 6.0) if d > 0.97 else 0.6
            px_ = (139 * ga, 92 * ga, 246 * ga, ga) if d < 2.2 else (0.0, 0.0, 0.0, 0.0)
            rg = ring_px(dx, dy) if abs(dy) < RB * 1.1 else None
            if rg and dy < 0:
                px_ = over(px_, rg)
            if d < 1.0:
                z = sqrt(1 - d2)
                dif = max(0.0, dx * lx + dy * ly + z * lz)
                band = sin(dy * 16 + sin(dx * 3.5 + dy * 2.2) * 1.7) * 0.5 + sin(dy * 41 + dx * 2) * 0.18
                r, g, b = ramp(0.08 + 0.8 * dif ** 0.85 + 0.07 * band)
                rim = (1 - z) ** 2.6 * (1 - dif) * 0.85
                r, g, b = r + 220 * rim, g + 70 * rim, b + 200 * rim
                hl = exp(-((dx + 0.36) ** 2 + (dy + 0.4) ** 2) / 0.035) * 0.55
                r, g, b = min(255, r + 255 * hl), min(255, g + 240 * hl), min(255, b + 255 * hl)
                a = min(1.0, (1 - d) * R * 1.3)
                px_ = over(px_, (r * a, g * a, b * a, a))
            if rg and dy >= 0:
                px_ = over(px_, rg)
            al = px_[3]
            i = x * 4
            if al > 0.002:
                row[i] = min(255, int(px_[0] / al))
                row[i + 1] = min(255, int(px_[1] / al))
                row[i + 2] = min(255, int(px_[2] / al))
                row[i + 3] = min(255, int(al * 255))
        rows.append(row)
        yield None
    write_png(path, W, H, rows)
    yield path


class Particles:
    """Pooled glowing particles on one canvas: sparkle trails, click bursts, shooting-star dust and ripples.
    Particles stay local, so each frame only repaints the small area they cover."""

    def __init__(self, cv, app, bg=BG, cap=110):
        self.cv, self.app, self.bg, self.cap = cv, app, bg, cap
        self.pool, self.live, self.rings = [], [], []
        self.rnd = _Rng(int(time.perf_counter() * 1000) % 99991 + 3)

    def emit(self, x, y, n=8, cols=(ACCENT_H, PINK, "#ffffff", "#f5d0fe"), speed=140, life=0.7, size=2.2, grav=60,
             spread=6.2832, ang=0.0, drag=2.0):
        cv, rnd = self.cv, self.rnd
        for _ in range(n):
            if len(self.live) >= self.cap:
                old = self.live.pop(0)
                cv.itemconfigure(old[8], state="hidden")
                self.pool.append(old[8])
            iid = self.pool.pop() if self.pool else cv.create_oval(0, 0, 0, 0, outline="", tags=("fx",))
            a = ang + (rnd() - 0.5) * spread
            sp = speed * (0.3 + 0.7 * rnd()) * _S
            lf = life * (0.55 + 0.45 * rnd())
            self.live.append([x, y, math.cos(a) * sp, math.sin(a) * sp, lf, lf, size * (0.6 + 0.7 * rnd()) * _S,
                              cols[int(rnd() * len(cols))], iid, grav * _S, drag])
        cv.tag_raise("fx")
        self.app.wake()

    def ring(self, x, y, r1=30, col=ACCENT_H, dur=0.55, width=2):
        cv = self.cv
        iid = cv.create_oval(x, y, x, y, outline=col, width=px(width), tags=("fx",))
        self.rings.append(iid)

        def step(e):
            r = px(4) + px(r1) * e
            cv.coords(iid, x - r, y - r, x + r, y + r)
            cv.itemconfigure(iid, outline=lerp_color(col, self.bg, e ** 1.4))

        def fin():
            cv.delete(iid)
            if iid in self.rings:
                self.rings.remove(iid)
        self.app.ticker.animate(("ring", iid), dur, step, done=fin)

    def frame(self, now, dt):
        if not self.live:
            return
        cv, keep = self.cv, []
        for n, p in enumerate(self.live):
            if n and n % 6 == 0:
                self.app.flush()  # one burst at a time: several small repaints instead of one huge one
            p[4] -= dt
            if p[4] <= 0:
                cv.itemconfigure(p[8], state="hidden")
                self.pool.append(p[8])
                continue
            k = max(0.0, 1 - p[10] * dt)
            p[2] *= k
            p[3] = p[3] * k + p[9] * dt
            p[0] += p[2] * dt
            p[1] += p[3] * dt
            t = p[4] / p[5]
            r = p[6] * (0.35 + 0.65 * t)
            cv.coords(p[8], p[0] - r, p[1] - r, p[0] + r, p[1] + r)
            cv.itemconfigure(p[8], fill=lerp_color(self.bg, p[7], min(1.0, t * 1.6)), state="normal")
            keep.append(p)
        self.live = keep
        self.app.flush()


class GalaxyLayer:
    """Per-canvas sky: the shared painted backdrop (with scroll parallax), twinkling flare stars and shooting
    stars that shed sparks. Twinkles are done one screen cell per frame so repaints stay tiny."""
    STAR_COLS = ("#ffffff", "#e9dcff", "#f5d0fe", "#c7d2fe", "#a5f3fc")

    def __init__(self, cv, app, stars=40, nebula=True, seed=1, bg=BG, strength=0.3, kind="page", fx=None):
        # One static backdrop: the same painted image sits under the sidebar and every page, pinned to the window
        # so they read as one continuous background. Nothing in it animates, so nothing flickers.
        self.cv, self.app, self.bg, self.kind = cv, app, bg, "page"
        self.fx = fx or Particles(cv, app, bg)
        self.img = cv.create_image(0, 0, image=app.galaxy.img["page"], anchor="nw", tags=("sky", "skyimg"))
        self.geo = None
        cv.tag_lower("skyimg")
        cv.bind("<Configure>", lambda e: cv.after_idle(self.pin), add="+")
        cv.bind("<Map>", lambda e: cv.after_idle(self.pin), add="+")

    def pin(self, e=None):
        """Keep the backdrop fixed to the window: called on every scroll step, resize and frame."""
        cv = self.cv
        try:
            gx = cv.winfo_rootx() - self.app.root.winfo_rootx()
        except Exception:
            gx = 0
        geo = (cv.canvasy(0), cv.canvasx(0), gx)
        if geo != self.geo:
            self.geo = geo
            cv.coords(self.img, geo[1] - gx, geo[0])

    def frame(self, now, dt):
        self.pin()
        if self.fx.live:
            self.fx.frame(now, dt)


# ---------------------------------------------------------------------------------------------- smooth scroller
class Scroller(ctk.CTkFrame):
    """A page body: one canvas with the galaxy sky and every piece of content drawn on it (Comp objects), eased
    smooth scrolling, hover / click hit-testing and staggered fly-in animations."""

    def __init__(self, master, app, header=0, padx=(36, 30), sky=True, stars=120, seed=1, bg=BG):
        super().__init__(master, fg_color=bg, corner_radius=0)
        self.app = app
        self.bgc = bg
        self.cv = ctk.CTkCanvas(self, bg=bg, highlightthickness=0, bd=0, yscrollincrement=0)
        self.cv.pack(fill="both", expand=True)
        self.sb = ctk.CTkScrollbar(self, command=self._sb_cmd, width=12, fg_color=bg, button_color="#2a1d48",
                                   button_hover_color=ACCENT, corner_radius=6, bg_color=bg)
        self.sb_shown = False
        self.items, self.hits, self.slots = [], [], []
        self.header_h = px(header)
        self.padl, self.padr = px(padx[0]), px(padx[1])
        self.pos = self.target = 0.0
        self.content_h = 1
        self.dy = {}
        self.on_layout = []
        self.cv._scroll_target = self
        self._scroll_target = self
        self.fx = Particles(self.cv, app, bg)
        self.sky = GalaxyLayer(self.cv, app, max(16, stars // 3), seed=seed, bg=bg, fx=self.fx) if sky else None
        self._trail = (0, 0, 0.0)
        self._lay_job = None
        self._size = (0, 0)
        self.hot, self._cur, self._mxy = None, "", None
        self.cv.bind("<Configure>", self._cfg)
        self.cv.bind("<Motion>", self._motion)
        self.cv.bind("<Leave>", self._leave)
        self.cv.bind("<Button-1>", self._click)

    def _cfg(self, e):
        if (e.width, e.height) != self._size:
            self._size = (e.width, e.height)
            self.relayout_soon()

    # ---- content
    def _track(self, c):
        if c.interactive and c not in self.hits:
            self.hits.append(c)

    def add(self, comp, top=0, bottom=12, index=None):
        it = {"k": "c", "c": comp, "top": px(top), "bottom": px(bottom)}
        if index is None:
            self.items.append(it)
        else:
            self.items.insert(index, it)
        self._track(comp)
        self.relayout_soon()
        return comp

    def add_grid(self, comps, cols, gap=12, top=0, bottom=12, min_h=0):
        it = {"k": "g", "cs": list(comps), "cols": cols, "gap": px(gap), "top": px(top), "bottom": px(bottom),
              "min_h": px(min_h)}
        for c in comps:
            self._track(c)
        self.items.append(it)
        self.relayout_soon()
        return it

    def add_text(self, text, top=10, bottom=8, font=None, fill=DIM):
        return self.add(CLabel(self, text, font or self.app.c_section, fill), top=top, bottom=bottom)

    def add_float(self, comp):
        """Content positioned by its owner (header buttons, hero buttons) - still hit-tested here."""
        self._track(comp)
        return comp

    def _comps(self, it):
        return it["cs"] if it["k"] == "g" else [it["c"]]

    def clear(self, keep=()):
        for it in self.items:
            for c in self._comps(it):
                if c not in keep:
                    c.destroy()
        self.items = []
        self.hits = [h for h in self.hits if h.alive]
        self.hot = None
        self.dy = {}
        self.relayout_soon()

    def remove(self, comp):
        self.items = [it for it in self.items if comp not in self._comps(it)]
        comp.destroy()
        self.hits = [h for h in self.hits if h.alive]
        if self.hot is comp:
            self.hot = None
        self.relayout_soon()

    # ---- layout
    def relayout_soon(self):
        if self._lay_job is None:
            self._lay_job = self.after_idle(self._lay_now)

    def _lay_now(self):
        self._lay_job = None
        self.relayout()

    def inner_width(self):
        return max(px(200), self.cv.winfo_width() - self.padl - self.padr)

    def relayout(self):
        cv = self.cv
        W, H = cv.winfo_width(), cv.winfo_height()
        if W < 60:
            return
        x0, iw = self.padl, self.inner_width()
        y = self.header_h
        slots = []
        for it in self.items:
            y += it["top"]
            if it["k"] == "c":
                c = it["c"]
                h = c.size(iw)
                slots.append((c, x0, y))
                y += h
            else:
                cols, gap, cs = it["cols"], it["gap"], it["cs"]
                cw = int((iw - gap * (cols - 1)) / cols)
                for r0 in range(0, len(cs), cols):
                    row = cs[r0:r0 + cols]
                    rh = max([it["min_h"]] + [c.natural(cw) for c in row])
                    for ci, c in enumerate(row):
                        c.size(cw, rh)
                        slots.append((c, x0 + ci * (cw + gap), y))
                    y += rh + (gap if r0 + cols < len(cs) else 0)
            y += it["bottom"]
        self.slots = slots
        self._place_slots()
        self.content_h = y + px(26)
        cv.configure(scrollregion=(0, 0, W, max(self.content_h, H)))
        for fn in self.on_layout:
            _safe(lambda: fn(W, H))
        self.target = min(self.target, self.max_pos())
        self.pos = min(self.pos, self.max_pos())
        self._apply_pos()

    def _place_slots(self):
        dy = self.dy
        for c, x, y in self.slots:
            c.moveto(x, y + dy.get(c, 0))

    def frame(self, now, dt):
        if self.sky:
            self.sky.frame(now, dt)
        elif self.fx.live:
            self.fx.frame(now, dt)

    # ---- pointer
    def _hit_at(self, cx, cy):
        for c in reversed(self.hits):
            if c.alive and c.built() and c.contains(cx, cy):
                return c
        return None

    def _motion(self, e=None):
        if e is not None:
            self._mxy = (e.x, e.y)
        if not self._mxy:
            return
        cx, cy = self.cv.canvasx(self._mxy[0]), self.cv.canvasy(self._mxy[1])
        if e is not None:
            lx, ly, lt = self._trail
            t = time.perf_counter()
            if abs(e.x - lx) + abs(e.y - ly) > px(9) and t - lt > 0.022:
                self._trail = (e.x, e.y, t)
                self.fx.emit(cx, cy, n=1, cols=("#f5d0fe", ACCENT_H, "#ffffff", "#a5f3fc", PINK), speed=26,
                             life=0.8, size=2.1, grav=-22, drag=1.0)
        h = self._hit_at(cx, cy)
        if h is not self.hot:
            if self.hot is not None and self.hot.alive:
                _safe(self.hot.leave)
            self.hot = h
        cur = ""
        if h is not None:
            try:
                cur = h.motion(cx - h.x, cy - h.y) or ""
            except Exception:
                cur = ""
        if cur != self._cur:
            self._cur = cur
            self.cv.configure(cursor=cur)

    def _leave(self, e):
        self._mxy = None
        if self.hot is not None and self.hot.alive:
            _safe(self.hot.leave)
        self.hot = None
        if self._cur:
            self._cur = ""
            self.cv.configure(cursor="")

    def _click(self, e):
        cx, cy = self.cv.canvasx(e.x), self.cv.canvasy(e.y)
        h = self._hit_at(cx, cy)
        if h is not None:
            self.fx.emit(cx, cy, n=12, speed=190, life=0.6, size=2.3, grav=170)
            self.fx.ring(cx, cy, 26, ACCENT_H, 0.45)
            h.click(cx - h.x, cy - h.y)

    # ---- scrolling
    def max_pos(self):
        return max(0, self.content_h - self.cv.winfo_height())

    def scroll(self, delta):
        self.target = max(0.0, min(self.max_pos(), self.target + delta))
        self.app.ticker.add_loop(("scroll", id(self)), self._scroll_step)

    def to_top(self):
        self.target = self.pos = 0.0
        self._apply_pos()

    def _scroll_step(self, now, dt):
        self.app.scroll_quiet = now + 0.25  # background effects pause while the page moves
        d = self.target - self.pos
        if abs(d) < 0.6:
            self.pos = self.target
            self._apply_pos()
            self._motion()
            return False
        self.pos += d * min(1.0, dt * 14)
        self._apply_pos()
        return True

    def _apply_pos(self):
        H = self.cv.winfo_height()
        total = max(self.content_h, H, 1)
        self.cv.yview_moveto(self.pos / total)
        if self.sky:
            self.sky.pin()  # the galaxy moves with the scroll in the same repaint - never a black gap
        need = self.content_h > H + 2
        if need != self.sb_shown:
            self.sb_shown = need
            if need:
                self.sb.place(relx=1.0, y=4, relheight=0.985, anchor="ne", x=-3)
            else:
                self.sb.place_forget()
        if need:
            self.sb.set(self.pos / total, (self.pos + H) / total)

    def _sb_cmd(self, *a):
        H = self.cv.winfo_height()
        total = max(self.content_h, H, 1)
        if a and a[0] == "moveto":
            self.target = self.pos = max(0.0, min(self.max_pos(), float(a[1]) * total))
            self._apply_pos()
        elif a and a[0] == "scroll":
            step = H * 0.9 if len(a) > 2 and a[2] == "pages" else px(60)
            self.scroll(int(a[1]) * step)

    # ---- fly-in
    def intro(self, stagger=0.03, dist=26, dur=0.55):
        if not self.slots:
            self.relayout()
        H = self.cv.winfo_height()
        vis = [c for c, x, y in self.slots if y < self.pos + H + px(30)][:24]
        if not vis:
            return
        d0 = px(dist)
        for c in vis:
            self.dy[c] = d0
        self._place_slots()
        t0 = time.perf_counter()

        def step(now, dt):
            alive = False
            for n, c in enumerate(vis):
                p = (now - t0 - n * stagger) / dur
                p = 0.0 if p < 0 else 1.0 if p > 1 else p
                if p < 1:
                    alive = True
                self.dy[c] = d0 * (1 - ease_out(p))
            self._place_slots()
            if not alive:
                self.dy = {}
            return alive
        self.app.ticker.add_loop(("intro", id(self)), step)


# ---------------------------------------------------------------------------------------------- data table
class DataTable(ctk.CTkFrame):
    """Fast canvas-drawn table: only visible rows are drawn, eased scrolling, hover, selection, click-to-sort."""

    def __init__(self, master, app, cols, height=420, on_select=None, bg=CARD, outer=BG):
        super().__init__(master, fg_color=bg, corner_radius=16, border_width=1, border_color=BORDER, bg_color=outer,
                         height=height)
        self.app, self.cols, self.bgc = app, cols, bg
        self.pack_propagate(False)
        self.cv = ctk.CTkCanvas(self, bg=bg, highlightthickness=0, bd=0)
        self.cv.pack(side="left", fill="both", expand=True, padx=(px(8), 0), pady=px(6))
        self.sb = ctk.CTkScrollbar(self, command=self._sb_cmd, width=12, fg_color=bg, button_color="#2a1d48",
                                   button_hover_color=ACCENT, bg_color=bg)
        self.sb.pack(side="right", fill="y", padx=(2, 6), pady=10)
        self.rows, self.sel, self.hover = [], None, None
        self.sort_col, self.sort_rev = None, False
        self.on_select = on_select
        self.rh, self.hh = px(30), px(34)
        self.pos = self.target = 0.0
        self.cv._scroll_target = self
        self.cv.bind("<Configure>", lambda e: self.draw())
        self.cv.bind("<Motion>", self._motion)
        self.cv.bind("<Leave>", lambda e: self._set_hover(None))
        self.cv.bind("<Button-1>", self._click)

    def set_rows(self, rows):
        """rows: [{"id", "vals": [str], "sort": [any] (optional), "tag": None|dim|ok|warn|bad}]"""
        self.rows = list(rows)
        if self.sort_col is not None:
            self._sort()
        ids = {r["id"] for r in self.rows}
        if self.sel not in ids:
            self.sel = None
        self.pos = min(self.pos, self._maxpos())
        self.target = min(self.target, self._maxpos())
        self.draw()

    def selected(self):
        return next((r for r in self.rows if r["id"] == self.sel), None)

    def select(self, rid, notify=True):
        self.sel = rid
        self.draw()
        if notify and self.on_select:
            self.on_select(self.selected())

    def _maxpos(self):
        return max(0, len(self.rows) * self.rh - (self.cv.winfo_height() - self.hh))

    def _widths(self, W):
        tot = sum(c[2] for c in self.cols)
        return [W * c[2] / tot for c in self.cols]

    def draw(self):
        cv = self.cv
        cv.delete("all")
        W, H = cv.winfo_width(), cv.winfo_height()
        if W < 40:
            return
        ws = self._widths(W - px(10))
        f, fb, fh = self.app.c_body, self.app.c_card, self.app.c_chip
        cw = px(7.0)
        y0 = self.hh - self.pos
        first = max(0, int(self.pos // self.rh))
        last = min(len(self.rows), first + int(H // self.rh) + 2)
        for i in range(first, last):
            r = self.rows[i]
            y = y0 + i * self.rh
            if r["id"] == self.sel:
                round_rect(cv, px(2), y + px(2), W - px(6), y + self.rh - px(2), px(9), fill=ACCENT_DEEP,
                           outline="#4c2a86")
            elif i == self.hover:
                round_rect(cv, px(2), y + px(2), W - px(6), y + self.rh - px(2), px(9), fill=CARD_H, outline="")
            col = {"dim": DIM, "ok": OK, "warn": WARN, "bad": BAD}.get(r.get("tag"), TEXT)
            x = px(12)
            for c, (wd, v) in enumerate(zip(ws, r["vals"])):
                s = str(v)
                mx = max(3, int((wd - px(14)) / cw))
                if len(s) > mx:
                    s = s[:mx - 1] + "…"
                cv.create_text(x, y + self.rh / 2, text=s, anchor="w", font=fb if c == 0 else f,
                               fill=col if c == 0 or r.get("tag") in ("dim",) else (MUTED if col == TEXT else col))
                x += wd
        # header on top
        cv.create_rectangle(0, 0, W, self.hh, fill=self.bgc, outline="")
        cv.create_line(px(8), self.hh - 1, W - px(8), self.hh - 1, fill=BORDER)
        x = px(12)
        for c, wd in zip(self.cols, ws):
            arrow = ""
            if self.sort_col == c[0]:
                arrow = "  ▾" if self.sort_rev else "  ▴"
            cv.create_text(x, self.hh / 2, text=c[1].upper() + arrow, anchor="w", font=fh,
                           fill=ACCENT_H if self.sort_col == c[0] else DIM)
            x += wd
        if not self.rows:
            cv.create_text(W / 2, self.hh + px(40), text=getattr(self, "empty_text", "Nothing to show."),
                           font=f, fill=DIM)
        total = max(1, len(self.rows) * self.rh)
        vis = max(1, H - self.hh)
        self.sb.set(self.pos / total if total > vis else 0, (self.pos + vis) / total if total > vis else 1)

    def _row_at(self, y):
        if y < self.hh:
            return None
        i = int((y - self.hh + self.pos) // self.rh)
        return i if 0 <= i < len(self.rows) else None

    def _motion(self, e):
        self._set_hover(self._row_at(e.y))

    def _set_hover(self, i):
        if i != self.hover:
            self.hover = i
            self.draw()

    def _click(self, e):
        if e.y < self.hh:
            ws = self._widths(self.cv.winfo_width() - px(10))
            x = px(12)
            for c, wd in zip(self.cols, ws):
                if x - px(6) <= e.x < x + wd:
                    if self.sort_col == c[0]:
                        self.sort_rev = not self.sort_rev
                    else:
                        self.sort_col, self.sort_rev = c[0], c[0] not in ("name", "display", "label", "when")
                    self._sort()
                    self.draw()
                    return
                x += wd
            return
        i = self._row_at(e.y)
        if i is not None:
            self.select(self.rows[i]["id"])

    def _sort(self):
        ci = next((n for n, c in enumerate(self.cols) if c[0] == self.sort_col), None)
        if ci is None:
            return

        def key(r):
            v = (r.get("sort") or r["vals"])[ci]
            return (0, v) if isinstance(v, (int, float)) else (1, str(v).lower())
        self.rows.sort(key=key, reverse=self.sort_rev)

    def scroll(self, delta):
        self.target = max(0.0, min(self._maxpos(), self.target + delta * 0.8))
        self.app.ticker.add_loop(("tscroll", id(self)), self._step)

    def _step(self, now, dt):
        self.app.scroll_quiet = now + 0.25
        d = self.target - self.pos
        if abs(d) < 0.6:
            self.pos = self.target
            self.draw()
            return False
        self.pos += d * min(1.0, dt * 16)
        self.draw()
        return True

    def _sb_cmd(self, *a):
        total = max(1, len(self.rows) * self.rh)
        if a and a[0] == "moveto":
            self.target = self.pos = max(0.0, min(self._maxpos(), float(a[1]) * total))
            self.draw()
        elif a and a[0] == "scroll":
            self.scroll(int(a[1]) * (self.cv.winfo_height() if len(a) > 2 and a[2] == "pages" else px(60)))


# ---------------------------------------------------------------------------------------------- small widgets
BTN_STYLES = {  # fg, hover, text, border
    "primary": (VIOLET, "#a463ff", "#ffffff", None),
    "ghost": ("#1a1130", "#2b1a4f", TEXT, "#34245c"),
    "danger": ("#3a1226", "#5a1a32", "#ffd1dc", "#6d1d3c"),
    "pink": ("#be185d", "#db2777", "#ffffff", None),
}


def button(parent, text, cmd, kind="ghost", bg=BG, height=36, width=0, font=None):
    fg, hv, tc, bd = BTN_STYLES[kind]
    return ctk.CTkButton(parent, text=f"  {text}  ", command=cmd, height=height, width=width or 20,
                         corner_radius=height // 2, fg_color=fg, hover_color=hv, text_color=tc,
                         text_color_disabled="#6f6390", border_width=1 if bd else 0, border_color=bd or fg,
                         bg_color=bg, font=font or APP.f_btn)


def chip(parent, kind, bg=CARD):
    b, f, t = CHIPS[kind]
    return ctk.CTkLabel(parent, text=f" {t} ", fg_color=b, text_color=f, font=APP.f_chip, corner_radius=7,
                        height=20, bg_color=bg)


def label(parent, text, font=None, color=TEXT, bg="transparent", wrap=0, anchor="w", justify="left", height=0):
    kw = {"wraplength": wrap} if wrap else {}
    return ctk.CTkLabel(parent, text=text, font=font or APP.f_body, text_color=color, fg_color=bg, anchor=anchor,
                        justify=justify, height=height or 1, **kw)


def card_frame(parent, bg=BG, color=CARD, radius=16):
    return ctk.CTkFrame(parent, fg_color=color, corner_radius=radius, border_width=1, border_color=BORDER,
                        bg_color=bg)


def switch(parent, app, value=False, command=None, text="", bg=CARD):
    sw = ctk.CTkSwitch(parent, text=text, command=command, switch_width=44, switch_height=22, width=46,
                       progress_color=ACCENT, fg_color=TRACK_OFF, button_color="#efe7ff",
                       button_hover_color="#ffffff", text_color=TEXT, font=app.f_body, bg_color=bg)
    if value:
        sw.select()
    return sw


def bind_tree(w, seq, fn, skip=()):
    """Bind on a widget and everything inside it (customtkinter widgets are built from several tk widgets)."""
    if isinstance(w, skip):
        return
    try:
        w.bind(seq, fn, add="+")
    except Exception:
        pass
    for c in w.winfo_children():
        bind_tree(c, seq, fn, skip)


def pointer_inside(w):
    try:
        x, y = w.winfo_pointerxy()
        rx, ry = w.winfo_rootx(), w.winfo_rooty()
        return rx <= x < rx + w.winfo_width() and ry <= y < ry + w.winfo_height()
    except Exception:
        return False


class Hover:
    """Glowing border on hover, eased. card._border_base is the resting colour (changes when selected)."""

    def __init__(self, card, app, glow=BORDER_H, on_change=None):
        self.card, self.app, self.glow, self.v, self.inside = card, app, glow, 0.0, False
        self.on_change = on_change
        if not hasattr(card, "_border_base"):
            card._border_base = BORDER
        bind_tree(card, "<Enter>", self._enter)
        bind_tree(card, "<Leave>", lambda e: card.after(30, self._check))

    def _enter(self, e=None):
        if not self.inside:
            self.inside = True
            self._go(1.0)

    def _check(self):
        if self.inside and not pointer_inside(self.card):
            self.inside = False
            self._go(0.0)

    def _go(self, target):
        start = self.v

        def step(e):
            self.v = start + (target - start) * e
            self.paint()
        self.app.ticker.animate(("hover", id(self)), 0.18, step)

    def paint(self):
        _safe(lambda: self.card.configure(border_color=lerp_color(self.card._border_base, self.glow, self.v)))
        if self.on_change:
            _safe(lambda: self.on_change(self.v))


def rich_text(parent, app, height=300, bg=BG, color=INSET):
    tb = ctk.CTkTextbox(parent, height=height, fg_color=color, border_width=1, border_color=BORDER, corner_radius=14,
                        bg_color=bg, text_color=TEXT, font=app.f_body, wrap="word", scrollbar_button_color="#2a1d48",
                        scrollbar_button_hover_color=ACCENT, border_spacing=10)
    t = tb._textbox
    for tag, kw in (("h", dict(font=app.c_h2, foreground=TEXT, spacing1=px(6), spacing3=px(4))),
                    ("sec", dict(font=app.c_chip, foreground=ACCENT_H, spacing1=px(14), spacing3=px(4))),
                    ("k", dict(foreground=MUTED)), ("v", dict(foreground=TEXT)), ("dim", dict(foreground=DIM)),
                    ("ok", dict(foreground=OK)), ("warn", dict(foreground=WARN)), ("bad", dict(foreground=BAD)),
                    ("info", dict(foreground=ACCENT_H)), ("mono", dict(font=app.c_mono, foreground=MUTED)),
                    ("b", dict(font=app.c_card, foreground=TEXT)), ("time", dict(foreground=DIM))):
        t.tag_configure(tag, **kw)
    tb.configure(state="disabled")
    return tb


def text_put(tb, parts):
    tb.configure(state="normal")
    tb._textbox.delete("1.0", "end")
    for txt, tag in parts:
        tb._textbox.insert("end", txt, tag)
    tb.configure(state="disabled")


def ask(app, title, text, ok="Yes", danger=False):
    """Galaxy-styled modal yes/no dialog."""
    top = ctk.CTkToplevel(app.root, fg_color=CARD)
    top.withdraw()
    top.title(APP_NAME)
    top.transient(app.root)
    top.resizable(False, False)
    res = {"v": False}
    body = ctk.CTkFrame(top, fg_color=CARD, corner_radius=0)
    body.pack(fill="both", expand=True, padx=26, pady=(22, 18))
    label(body, title, app.f_h2).pack(fill="x")
    label(body, text, app.f_body, MUTED, wrap=440).pack(fill="x", pady=(8, 18))
    bar = ctk.CTkFrame(body, fg_color="transparent")
    bar.pack(fill="x")

    def close(v):
        res["v"] = v
        _safe(top.grab_release)
        top.destroy()
    button(bar, ok, lambda: close(True), "danger" if danger else "primary", bg=CARD).pack(side="right")
    button(bar, "Cancel", lambda: close(False), "ghost", bg=CARD).pack(side="right", padx=(0, 8))
    top.protocol("WM_DELETE_WINDOW", lambda: close(False))
    top.bind("<Escape>", lambda e: close(False))
    top.update_idletasks()
    w, h = top.winfo_reqwidth(), top.winfo_reqheight()
    x = app.root.winfo_rootx() + (app.root.winfo_width() - w) // 2
    y = app.root.winfo_rooty() + (app.root.winfo_height() - h) // 2
    top.geometry(f"+{max(0, x)}+{max(0, y)}")
    top.deiconify()
    dark_titlebar(top, CARD)
    set_window_icon(top)
    _safe(lambda: top.attributes("-alpha", 0.0))
    app.ticker.animate(("dlg", id(top)), 0.22, lambda e: _safe(lambda: top.attributes("-alpha", e)))
    top.after(60, lambda: _safe(top.grab_set))
    top.wait_window()
    return res["v"]


# ============================================================================
#  Profiles, analysis findings, benchmark (backend pieces used by the UI)
# ============================================================================
PROFILE_BASE = ["pv_telemetry", "pv_adid", "pv_suggestions", "pv_bing", "pv_activity", "pv_tailored", "pv_wer",
                "ps_widgets", "ps_copilot", "ps_bgapps", "ps_telemetry_svc", "ps_diag_svc", "ps_explorer",
                "ps_cortana", "ps_chat", "fn_gamemode", "fn_sticky", "vi_menu", "nw_delivery", "cl_temp", "cl_wer",
                "st_storagesense", "st_trim_on"]
PROFILE_GAMING = PROFILE_BASE + ["fn_gamedvr", "fn_gpu", "fn_hags", "pw_ultimate", "pw_usb", "pw_throttle",
                                 "ps_misc_svc", "ps_hw_svc", "ps_sysmain", "ps_gamebar", "ps_recall", "ps_edge",
                                 "pv_tasks", "vi_transparency", "vi_mouse", "cl_dns", "cl_fnlogs", "ps_kill_now"]
PROFILES = {
    "balanced": ("Balanced", "Everyday use: privacy and background clean-up with no trade-offs. Power plan untouched.",
                 PROFILE_BASE),
    "gaming": ("Gaming", "Balanced + game settings, max-performance power plan (desktops), fewer background services.",
               PROFILE_GAMING),
    "competitive": ("Competitive", "Gaming + every ADVANCED process/latency cut. Read the review list: some "
                    "conveniences (auto-start apps, background updaters) are turned off.",
                    PROFILE_GAMING + ["ps_svchost", "ps_user_svc", "ps_bgapps_policy", "ps_startup_junk",
                                      "ps_tasks_extra", "ps_more_manual", "vi_effects", "vi_startdelay",
                                      "fn_priority", "fn_fso", "pw_fastboot", "ps_search"]),
    "productivity": ("Productivity", "Balanced + fewer interruptions; keeps search indexing and SysMain for fast "
                     "app/file access. Balanced power plan.",
                     PROFILE_BASE + ["ps_misc_svc", "pv_tasks", "vi_startdelay", "cl_do", "pw_balanced"]),
    "saver": ("Power Saver", "Battery first: Power saver (or Balanced) plan and fewer background wake-ups.",
              PROFILE_BASE + ["pw_saver", "ps_bgapps_policy", "ps_gamebar", "vi_transparency", "ps_kill_now"]),
    "custom": ("Custom", "Your own saved selection. Use 'Save selection as Custom' to update it.", None),
}


def profile_plan(key, applied, custom=None):
    """-> (to_select, skipped[(tid, reason)]) - only tweaks supported on this PC, never experimental ones."""
    ids = custom if key == "custom" else PROFILES[key][2]
    sel, skipped = [], []
    for tid in dict.fromkeys(ids or []):
        tw = get_tweak(tid)
        if not tw:
            continue
        if key == "saver" and tid == "pw_saver" and _req_state("saver_plan") is False:
            tid, tw = "pw_balanced", TWEAKS["pw_balanced"]
        if tw.get("level") == "experimental" and key != "custom":
            skipped.append((tid, "experimental"))
            continue
        ok, reason, _ = compat(tw)
        if not ok:
            skipped.append((tid, reason))
            continue
        if tid in applied and not tw.get("oneshot"):
            continue
        if key in ("gaming", "competitive") and tid in ("pw_ultimate", "pw_throttle") and hw_is_laptop():
            skipped.append((tid, "laptop - kept on battery-friendly settings"))
            continue
        sel.append(tid)
    return sel, skipped


def build_findings(d, applied):
    """Rules over the analysis data -> [{sev: ok/info/warn/bad, title, detail, fix}]."""
    F = []
    add = lambda sev, title, detail="", fix=None: F.append({"sev": sev, "title": title, "detail": detail, "fix": fix})
    deep, fast = d.get("deep") or {}, hw_fast()
    laptop = hw_is_laptop()
    # security first - we never weaken it, but we do report it
    av = deep.get("av") or {}
    if av.get("rt") is False:
        add("bad", "Microsoft Defender real-time protection is OFF",
            "Turn it back on in Windows Security unless another antivirus is installed.")
    fw = [x for x in _as_list(deep.get("fw")) if x.get("on") is False]
    if fw:
        add("bad", "Windows Firewall is off for: " + ", ".join(x.get("n", "?") for x in fw),
            "Turn it back on in Windows Security > Firewall & network protection.")
    if pending_reboot():
        add("warn", "A restart is pending", "Windows Update or a driver is waiting for a restart. Restart before "
                                           "benchmarking or tweaking.")
    up = uptime_seconds()
    if up > 7 * 86400:
        add("info", f"PC has been running for {fmt_uptime(up)}", "A restart clears leaked memory and stuck services.")
    # power
    plan = deep.get("plan") or ""
    if not laptop and "pw_ultimate" not in applied and HIGHPERF_GUID not in plan.lower() and PLAN_NAME not in plan:
        add("info", "Power plan is not a high-performance plan", plan.split(":")[-1].strip()[:80], "pw_ultimate")
    # game settings
    if reg_read("HKCU", r"Software\Microsoft\GameBar", "AutoGameModeEnabled")[2] == 0:
        add("warn", "Game Mode is turned off", "", "fn_gamemode")
    if reg_read("HKCU", r"System\GameConfigStore", "GameDVR_Enabled")[2] != 0 and "fn_gamedvr" not in applied:
        add("warn", "Background game recording (Game DVR) may be on", "It uses the GPU video encoder while you play.",
            "fn_gamedvr")
    if fast["build"] >= 19041:
        hags = reg_read("HKLM", r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode")[2]
        if hags == 2:
            add("ok", "Hardware-accelerated GPU scheduling is on")
        else:
            add("info", "Hardware-accelerated GPU scheduling is off",
                "Supported on GTX 1000 / RX 5000 / Arc and newer with current drivers.", "fn_hags")
    # memory
    mem = d.get("mem") or {}
    if mem.get("pct", 0) >= 85:
        top = ", ".join(f"{p['name']} {fmt_bytes(p['priv'])}" for p in d.get("top_ram", [])[:4])
        add("warn", f"Memory is {mem['pct']}% used", "Biggest users: " + top, "ps_kill_now")
    if mem.get("commit_pct", 0) >= 90:
        add("warn", "Commit charge is close to the limit",
            "Programs may fail to allocate memory. Let Windows manage the page file size automatically.")
    if mem.get("standby") is not None:
        add("ok", f"Standby cache: {fmt_bytes(mem['standby'])}, free: {fmt_bytes(mem['free'])}",
            "Standby memory is a cache Windows hands to programs instantly - it is not 'used' RAM and does not need "
            "clearing.")
    # storage
    dk = hw_disks()
    for disk in _as_list(deep.get("disks")):
        if disk.get("health") and disk["health"] not in ("Healthy", "0"):
            add("bad", f"Drive '{disk.get('name')}' reports health: {disk['health']}",
                "Back up your files and check the drive with the manufacturer's tool.")
    for v in _as_list(deep.get("vols")):
        try:
            if v.get("size") and v.get("free") is not None and v["free"] / v["size"] < 0.10:
                add("warn", f"Drive {v['letter']}: is almost full ({fmt_bytes(v['free'])} free)",
                    "Below ~10% free, Windows Update and SSD performance suffer.", "cl_temp")
        except (TypeError, ZeroDivisionError):
            pass
    if dk:
        if dk[0] == "HDD":
            add("info", "Windows is installed on a hard drive (HDD)",
                "An SSD is the single biggest responsiveness upgrade. Keep SysMain enabled on HDDs.")
        te = hw_trim_enabled()
        if dk[1] and te is False:
            add("warn", "TRIM is disabled", "SSD write speed degrades over time without it.", "st_trim_on")
        elif dk[1] and te:
            add("ok", "TRIM is enabled for SSDs")
    # startup / processes
    n_start = sum(1 for it in list_startup() if it["enabled"])
    if n_start > 8:
        add("info", f"{n_start} apps start with Windows", "Review them on the Startup Apps page.", "ps_startup_junk")
    n_proc = d.get("n_proc", 0)
    n_svchost = sum(1 for p in d.get("procs", []) if p["name"].lower() == "svchost.exe")
    if n_svchost > 60 and fast["ram_gb"] >= 8 and "ps_svchost" not in applied:
        add("info", f"{n_svchost} svchost.exe processes ({n_proc} processes in total)",
            "Grouping services can remove 30-70 processes (advanced: trades service isolation).", "ps_svchost")
    # network
    nics = _as_list(deep.get("nics"))
    up_nics = [n for n in nics if n.get("status") == "Up"]
    wifi_up = [n for n in up_nics if "802.11" in str(n.get("media")) or "wi-fi" in str(n.get("desc")).lower()
               or "wireless" in str(n.get("desc")).lower()]
    if wifi_up and len(wifi_up) == len(up_nics):
        add("info", "You are on Wi-Fi", "A cable gives lower and steadier latency than any setting can. If you stay "
                                       "on Wi-Fi, keep the adapter at full power while plugged in.", "nw_wifi_power")
    # GPU / vendor advice (recommendations only - the app never edits driver profiles)
    vend = fast["gpu_vendors"]
    for g in _as_list(deep.get("gpus")):
        try:
            age = (time.time() - time.mktime(time.strptime(g.get("date") or "", "%Y-%m-%d"))) / 86400
        except (ValueError, OverflowError):
            age = 0
        if age > 240 and "basic" not in str(g.get("name")).lower():
            add("info", f"GPU driver for {g.get('name')} is {int(age // 30)} months old",
                "Install the latest driver from the GPU maker's site (fixes and game-ready optimizations).")
        if g.get("hz") and int(g["hz"] or 0) == 60:
            add("info", f"{g.get('name')}: display runs at 60 Hz",
                "If your monitor supports more, pick it in Settings > Display > Advanced display.")
    if "nvidia" in vend:
        add("info", "NVIDIA tips (set in NVIDIA Control Panel / App)",
            "Fortnite has NVIDIA Reflex built in - turn it on in-game (On + Boost). Power management mode: "
            "'Prefer maximum performance' for Fortnite only.")
    if "amd" in vend:
        add("info", "AMD tips (set in AMD Software: Adrenalin)",
            "Use Radeon Anti-Lag for the game profile and keep Radeon Chill off while competing.")
    vbs = str(deep.get("vbs") or "")
    if vbs == "2":
        add("info", "Virtualization-based security (Memory Integrity) is running",
            "A security feature that can cost a few percent in some games. This app does not change it.")
    if not is_admin():
        add("warn", "Not running as administrator",
            "Most tweaks need admin rights. Build the EXE with --uac-admin or run it as administrator.")
    order = {"bad": 0, "warn": 1, "info": 2, "ok": 3}
    F.sort(key=lambda f: order[f["sev"]])
    return F


def run_analysis():
    deep = hw_deep(refresh=True)
    procs = process_usage(1.0)
    m = memory_status()
    ml = memory_lists()
    mem = {"pct": m.dwMemoryLoad, "used": m.ullTotalPhys - m.ullAvailPhys, "total": m.ullTotalPhys,
           "commit": m.ullTotalPageFile - m.ullAvailPageFile, "limit": m.ullTotalPageFile,
           "commit_pct": int((m.ullTotalPageFile - m.ullAvailPageFile) * 100 / max(1, m.ullTotalPageFile)),
           "free": ml[0] if ml else None, "standby": ml[1] if ml else None}
    gpu = None
    try:
        p = Pdh({"gpu": r"\GPU Engine(*)\Utilization Percentage"})
        time.sleep(1.0)
        gpu = gpu_3d_load(p.collect().get("gpu"))
        p.close()
    except Exception:
        pass
    return {"deep": deep, "procs": procs, "n_proc": len(procs), "mem": mem, "gpu3d": gpu,
            "top_ram": sorted(procs, key=lambda p: -p["priv"])[:10],
            "top_cpu": sorted(procs, key=lambda p: -p["cpu"])[:8], "err": HW.get("deep_err")}


def last_boot_ms():
    rc, out = _ps("$e=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';"
                  "Id=100} -MaxEvents 1 -ErrorAction SilentlyContinue; if($e){ $x=[xml]$e.ToXml(); "
                  "($x.Event.EventData.Data | Where-Object Name -eq 'BootTime').'#text' }", timeout=60)
    m = re.search(r"\d+", out or "")
    return int(m.group(0)) if m else None


def run_benchmark(duration, progress):
    """Measures this PC for `duration` seconds. Every number is measured, nothing is estimated."""
    deep = hw_deep()
    gws = [g for g in _as_list(deep.get("gw")) if IPV4_RE.match(str(g))]
    targets = ([("Router", gws[0])] if gws else []) + [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8")]
    pings = {}

    def pinger(label, host):
        pings[label] = ping_stats(host, count=max(10, duration), interval=max(0.2, duration / max(10, duration) - 0.05))
    threads = [threading.Thread(target=pinger, args=t, daemon=True) for t in targets]
    for t in threads:
        t.start()
    try:
        pdh = Pdh({"dpc": r"\Processor(_Total)\% DPC Time", "int": r"\Processor(_Total)\% Interrupt Time",
                   "idle": r"\PhysicalDisk(_Total)\% Idle Time", "bps": r"\PhysicalDisk(_Total)\Disk Bytes/sec",
                   "q": r"\PhysicalDisk(_Total)\Current Disk Queue Length", "gpu": r"\GPU Engine(*)\Utilization Percentage",
                   "ctx": r"\System\Context Switches/sec", "thr": r"\System\Threads"})
    except Exception:
        pdh = None
    cpu = CpuMeter()
    S = {k: [] for k in ("cpu", "dpc", "int", "busy", "bps", "gpu", "ram", "procs", "ctx", "thr")}
    t_end = time.time() + duration
    i = 0
    while time.time() < t_end:
        time.sleep(1.0)
        i += 1
        S["cpu"].append(cpu.sample())
        m = memory_status()
        S["ram"].append(m.ullTotalPhys - m.ullAvailPhys)
        S["procs"].append(len(list_processes()))
        if pdh:
            v = pdh.collect()
            for k, src in (("dpc", "dpc"), ("int", "int"), ("bps", "bps"), ("ctx", "ctx"), ("thr", "thr")):
                if isinstance(v.get(src), float):
                    S[k].append(v[src])
            if isinstance(v.get("idle"), float):
                S["busy"].append(max(0.0, 100.0 - min(100.0, v["idle"])))
            g = gpu_3d_load(v.get("gpu"))
            if g is not None:
                S["gpu"].append(g)
        progress(min(0.95, i / duration))
    if pdh:
        pdh.close()
    for t in threads:
        t.join(timeout=30)
    avg = lambda xs: (sum(xs) / len(xs)) if xs else None
    try:
        tr = timer_resolution()[2] / 10000.0
    except Exception:
        tr = None
    res = {"cpu_avg": avg(S["cpu"]), "cpu_peak": max(S["cpu"]) if S["cpu"] else None, "dpc": avg(S["dpc"]),
           "int": avg(S["int"]), "ram": avg(S["ram"]), "procs": avg(S["procs"]), "threads": avg(S["thr"]),
           "ctx": avg(S["ctx"]), "disk_busy": avg(S["busy"]), "disk_bps": avg(S["bps"]), "gpu": avg(S["gpu"]),
           "timer_ms": tr, "boot_ms": last_boot_ms(), "ping": pings, "frametime": None}
    progress(1.0)
    return res


BENCH_ROWS = [  # key, label, formatter, lower_is_better
    ("procs", "Background processes", lambda v: f"{v:.0f}", True),
    ("threads", "Threads", lambda v: f"{v:.0f}", True),
    ("cpu_avg", "CPU load (idle, avg)", lambda v: f"{v:.1f} %", True),
    ("cpu_peak", "CPU load (peak)", lambda v: f"{v:.1f} %", True),
    ("dpc", "DPC time", lambda v: f"{v:.2f} %", True),
    ("int", "Interrupt time", lambda v: f"{v:.2f} %", True),
    ("ctx", "Context switches / s", lambda v: f"{v:,.0f}", True),
    ("ram", "RAM in use", lambda v: fmt_bytes(v), True),
    ("disk_busy", "Disk busy", lambda v: f"{v:.1f} %", True),
    ("disk_bps", "Disk traffic", lambda v: fmt_bytes(v) + "/s", True),
    ("gpu", "GPU 3D load (idle)", lambda v: f"{v:.1f} %", True),
    ("timer_ms", "Timer resolution", lambda v: f"{v:.2f} ms", True),
    ("boot_ms", "Last boot duration (Windows log)", lambda v: f"{v / 1000:.1f} s", True),
]


def bench_rows(r):
    rows = [(lbl, r.get(k), fmt, lower) for k, lbl, fmt, lower in BENCH_ROWS]
    for name, p in sorted((r.get("ping") or {}).items()):
        if p:
            rows.append((f"Ping {name} (avg)", p.get("avg"), lambda v: f"{v:.1f} ms", True))
            rows.append((f"Ping {name} (jitter)", p.get("jitter"), lambda v: f"{v:.1f} ms", True))
            rows.append((f"Ping {name} (loss)", p.get("loss"), lambda v: f"{v:.0f} %", True))
    return rows


PROTECTED_PROCS = {"system", "idle", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
                   "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
                   "memory compression", "secure system", "msmpeng.exe", "securityhealthservice.exe", "nissrv.exe",
                   "easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "vgc.exe", "audiodg.exe",
                   "sihost.exe", "ctfmon.exe", "explorer.exe", "spoolsv.exe", "wudfhost.exe", "conhost.exe"}


def make_svc_tweak(tid):
    parts = tid.split("|")
    if len(parts) != 3 or parts[2] not in ("3", "4") or not re.fullmatch(r"[\w.\- ]{1,80}", parts[1]):
        return None
    name, target = parts[1], int(parts[2])
    if svc_protected(name):
        return None
    return dict(id=tid, cat="services", title=f"Service {name} → {SVC_START_TXT[target]}",
                desc=f"Sets the startup type of the '{name}' service to {SVC_START_TXT[target]} and stops it.",
                ops=[SVC(name, target)], tags=(), level="advanced", reboot=False, rec=False, warn=None,
                oneshot=False)


PROFILE_ICONS = {"balanced": "", "gaming": "", "competitive": "", "productivity": "",
             "saver": "", "custom": ""}


# ---------------------------------------------------------------------------------------------- canvas toolkit
# Page content is drawn straight onto each page's one canvas (no child windows): scrolling, hover and fly-in
# animations only move canvas items, which Tk double-buffers - no tearing, no ghost text, no lag.
BTN_C = {  # fill, hover fill, text, outline
    "primary": (VIOLET, "#a463ff", "#ffffff", "#b98aff"),
    "ghost": ("#1a1130", "#2b1a4f", TEXT, "#34245c"),
    "danger": ("#3a1226", "#5a1a32", "#ffd1dc", "#6d1d3c"),
    "pink": ("#be185d", "#db2777", "#ffffff", "#f472b6"),
}


class Comp:
    interactive = False

    def __init__(self, sc):
        self.sc, self.cv, self.app = sc, sc.cv, sc.app
        self.tag = "c%x" % id(self)
        self._lk = None
        self.nat = {}
        self.x = self.y = 0
        self.w = self.hh = self.cw = 0
        self.alive = True
        self.hv = 0.0

    # ---- layout
    def size(self, w, minh=0):
        if self._lk != (w, minh) and self.alive:
            ox, oy = self.x, self.y
            self.cv.delete(self.tag)
            self.x = self.y = 0
            self._lk, self.w = (w, minh), w
            nat = self.build(w, minh)
            self.nat[w] = nat
            self.hh = max(nat, minh)
            if not self.cw:
                self.cw = w
            self.moveto(ox, oy)
        return self.hh

    def natural(self, w):
        if w not in self.nat:
            self.size(w)
        return self.nat[w]

    def redraw(self):
        if not self.alive or self._lk is None:
            return
        w, m = self._lk
        oh, ocw = self.hh, self.cw
        self._lk, self.nat = None, {}
        self.size(w, m)
        if (self.hh, self.cw) != (oh, ocw):
            self.sc.relayout_soon()

    def built(self):
        return self._lk is not None and self.alive

    def moveto(self, x, y):
        dx, dy = x - self.x, y - self.y
        if dx or dy:
            self.cv.move(self.tag, dx, dy)
            self.x, self.y = x, y

    def contains(self, cx, cy):
        return self.x <= cx < self.x + (self.cw or self.w) and self.y <= cy < self.y + self.hh

    def destroy(self):
        self.alive = False
        self.cv.delete(self.tag)

    def build(self, w, minh):
        return 0

    # ---- hit api (local coordinates)
    def motion(self, lx, ly):
        return ""

    def leave(self):
        pass

    def click(self, lx, ly):
        pass

    # ---- drawing helpers (local coordinates)
    def T(self, x, y, text, font, fill, anchor="nw", width=0, **kw):
        if width:
            kw["width"] = max(10, width)
        return self.cv.create_text(self.x + x, self.y + y, text=text, font=font, fill=fill, anchor=anchor,
                                   tags=(self.tag,), **kw)

    def R(self, x1, y1, x2, y2, r, fill, outline="", width=1, **kw):
        return self.cv.create_polygon(rr_points(self.x + x1, self.y + y1, self.x + x2, self.y + y2, r), fill=fill,
                                      outline=outline, width=width, tags=(self.tag,), **kw)

    def O(self, x1, y1, x2, y2, fill, outline="", **kw):
        return self.cv.create_oval(self.x + x1, self.y + y1, self.x + x2, self.y + y2, fill=fill, outline=outline,
                                   tags=(self.tag,), **kw)

    def Rect(self, x1, y1, x2, y2, fill, outline="", **kw):
        return self.cv.create_rectangle(self.x + x1, self.y + y1, self.x + x2, self.y + y2, fill=fill,
                                        outline=outline, tags=(self.tag,), **kw)

    def L(self, *pts, **kw):
        return self.cv.create_line(*[p + (self.x if k % 2 == 0 else self.y) for k, p in enumerate(pts)],
                                   tags=(self.tag,), **kw)

    def bb(self, i):
        b = self.cv.bbox(i)
        return (b[0] - self.x, b[1] - self.y, b[2] - self.x, b[3] - self.y) if b else (0, 0, 0, 0)

    def co(self, i, *pts):
        self.cv.coords(i, *[p + (self.x if k % 2 == 0 else self.y) for k, p in enumerate(pts)])

    def rr(self, i, x1, y1, x2, y2, r):
        self.co(i, *rr_points(x1, y1, x2, y2, r))

    def ic(self, i, **kw):
        self.cv.itemconfigure(i, **kw)

    def hover_to(self, target, paint, key="hv", dur=0.18):
        start = getattr(self, key)

        def step(e):
            setattr(self, key, start + (target - start) * e)
            if self.built():
                paint()
        self.app.ticker.animate((key, id(self)), dur, step)

    def shine(self):
        """A streak of light sweeps along the card's top edge."""
        if not self.built():
            return
        w, L = self.cw or self.w, px(90)
        sid = self.L(0, 0, 0, 0, fill=BORDER, width=px(2), capstyle="round")

        def step(e):
            if self.built():
                x = px(14) + (w - px(28) - L) * e
                self.co(sid, x, 0.5, x + L, 0.5)
                self.ic(sid, fill=lerp_color(BORDER, "#f3e8ff", math.sin(math.pi * e)))
        self.app.ticker.animate(("shine", id(self)), 0.65, step, ease=ease_in_out, done=lambda: self.cv.delete(sid))

    def chip_at(self, kind, x, cy, lim=1e9, state="normal"):
        b, f, t = CHIPS[kind]
        tid = self.T(x + px(8), cy, t, self.app.c_chip, f, anchor="w")
        tb = self.bb(tid)
        cw = tb[2] - tb[0] + px(16)
        if x + cw > lim:
            self.cv.delete(tid)
            return x, None
        r = self.R(x, cy - px(9), x + cw, cy + px(9), px(7), fill=b)
        self.cv.tag_raise(tid, r)
        if state != "normal":
            self.ic(r, state=state)
            self.ic(tid, state=state)
        return x + cw + px(5), (r, tid)


class Pill:
    """A rounded button drawn by its owning Comp."""

    def __init__(self, text, cmd, kind="ghost", h=36, enabled=True):
        self.text, self.cmd, self.kind, self.h, self.enabled = text, cmd, kind, h, enabled
        self.v = 0.0
        self.box, self.ids, self.comp = (0, 0, 0, 0), None, None

    def draw(self, comp, x, y):
        f, hv, tc, bd = BTN_C[self.kind]
        H = px(self.h)
        t = comp.T(0, 0, self.text, comp.app.c_btn, tc if self.enabled else "#6f6390", anchor="w")
        tb = comp.bb(t)
        W = tb[2] - tb[0] + px(38)
        r = comp.R(x, y, x + W, y + H, H / 2, fill=f if self.enabled else "#140d24",
                   outline=bd if self.enabled else "#231938")
        comp.cv.tag_raise(t, r)
        comp.co(t, x + px(19), y + H / 2)
        self.ids, self.box, self.comp, self.v = (r, t), (x, y, x + W, y + H), comp, 0.0
        return W

    def hit(self, lx, ly):
        x1, y1, x2, y2 = self.box
        return x1 <= lx < x2 and y1 <= ly < y2

    def paint(self, base=None):
        if self.ids and self.comp and self.comp.built() and self.enabled:
            f, hv, tc, bd = BTN_C[self.kind]
            self.comp.ic(self.ids[0], fill=lerp_color(base or f, hv, self.v))

    def hover(self, on):
        if not self.enabled or not self.ids:
            return
        start, target = self.v, 1.0 if on else 0.0

        def step(e):
            self.v = start + (target - start) * e
            self.paint()
        self.comp.app.ticker.animate(("pill", id(self)), 0.16, step)


class PillHost(Comp):
    interactive = True

    def __init__(self, sc):
        super().__init__(sc)
        self.pills = []
        self._hp = None

    def pill_at(self, lx, ly):
        return next((p for p in self.pills if p.ids and p.hit(lx, ly)), None)

    def pill_motion(self, lx, ly):
        p = self.pill_at(lx, ly)
        if p is not self._hp:
            if self._hp:
                self._hp.hover(False)
            self._hp = p
            if p:
                p.hover(True)
        return p

    def motion(self, lx, ly):
        p = self.pill_motion(lx, ly)
        return "hand2" if p and p.enabled else ""

    def leave(self):
        if self._hp:
            self._hp.hover(False)
            self._hp = None

    def click(self, lx, ly):
        p = self.pill_at(lx, ly)
        if p and p.enabled and p.cmd:
            p.cmd()


class CButtons(PillHost):
    def __init__(self, sc, pills, gap=8):
        super().__init__(sc)
        self.pills, self.gap = list(pills), gap

    def build(self, w, minh):
        self._hp = None
        x = 0
        for p in self.pills:
            x += p.draw(self, x, 0) + px(self.gap)
        self.cw = max(1, x - px(self.gap))
        return max([px(p.h) for p in self.pills] + [1])

    def set(self, i, text=None, enabled=None, kind=None):
        p = self.pills[i]
        changed = False
        for attr, v in (("text", text), ("enabled", enabled), ("kind", kind)):
            if v is not None and getattr(p, attr) != v:
                setattr(p, attr, v)
                changed = True
        if changed:
            self.redraw()


class CLabel(Comp):
    def __init__(self, sc, text, font, fill=MUTED, wrap=True, anchor="nw"):
        super().__init__(sc)
        self.text, self.font, self.fill, self.wrap = text, font, fill, wrap

    def build(self, w, minh):
        self.tid = self.T(0, 0, self.text, self.font, self.fill, width=w if self.wrap else 0)
        b = self.bb(self.tid)
        self.cw = max(1, b[2])
        return max(1, b[3])

    def set(self, text=None, fill=None):
        if fill is not None:
            self.fill = fill
        if text is not None and text != self.text:
            self.text = text
            self.redraw()
        elif self.built():
            self.ic(self.tid, fill=self.fill)


class CNote(PillHost):
    def __init__(self, sc, text, fill="#1c0f38", outline="#4c2a86", color=TEXT, pills=(), font=None):
        super().__init__(sc)
        self.text, self.fill, self.outline, self.color, self.font = text, fill, outline, color, font
        self.pills = list(pills)

    def build(self, w, minh):
        self._hp = None
        bg = self.R(0, 0, w, 10, px(14), fill=self.fill, outline=self.outline)
        pw = sum(px(40) + len(p.text) * px(7) for p in self.pills)
        t = self.T(px(18), px(14), self.text, self.font or self.app.c_body, self.color, width=w - px(36) - pw)
        H = max(self.bb(t)[3] + px(14), px(46) if not self.pills else px(60))
        self.rr(bg, 0, 0, w, H, px(14))
        x = w - px(14)
        for p in reversed(self.pills):
            ph = px(p.h)
            pw_ = p.draw(self, 0, (H - ph) / 2)
            x -= pw_
            self.cv.move(p.ids[0], x, 0)
            self.cv.move(p.ids[1], x, 0)
            p.box = (x, p.box[1], x + pw_, p.box[3])
            x -= px(8)
        self.co(t, px(18), (H - (self.bb(t)[3] - self.bb(t)[1])) / 2)
        return H


class Toggle:
    """A switch drawn by its owning Comp; the knob springs across with a little overshoot."""
    W, H = 46, 24

    def __init__(self, value=False, on_paint=None):
        self.on, self.v = bool(value), 1.0 if value else 0.0
        self.disabled = False
        self.comp, self.on_paint = None, on_paint

    def draw(self, comp, x, y):
        W, H = px(self.W), px(self.H)
        self.comp, self.x, self.y = comp, x, y
        self.track = comp.R(x, y, x + W, y + H, H / 2, fill=TRACK_OFF)
        self.glow = comp.O(0, 0, 0, 0, fill=ACCENT, state="hidden")
        self.knob = comp.O(0, 0, 0, 0, fill="#efe7ff")
        self.box = (x - px(6), y - px(6), x + W + px(6), y + H + px(6))
        self.paint()

    def hit(self, lx, ly):
        x1, y1, x2, y2 = self.box
        return x1 <= lx < x2 and y1 <= ly < y2

    def paint(self):
        c = self.comp
        if c is None or not c.built():
            return
        W, H = px(self.W), px(self.H)
        m = px(3)
        d = H - 2 * m
        v = self.v
        kx = self.x + m + (W - 2 * m - d) * v
        c.co(self.knob, kx, self.y + m, kx + d, self.y + m + d)
        vc = max(0.0, min(1.0, v))
        if self.disabled:
            c.ic(self.track, fill="#1a1428")
            c.ic(self.knob, fill="#4a4060")
        else:
            c.ic(self.track, fill=lerp_color(TRACK_OFF, ACCENT, vc))
            c.ic(self.knob, fill=lerp_color("#d9ccf5", "#ffffff", vc))
        if self.on_paint:
            self.on_paint()

    def set(self, on, animate=True):
        on = bool(on)
        self.on = on
        start, target = self.v, 1.0 if on else 0.0
        if not animate or self.comp is None or not self.comp.built():
            self.v = target
            self.paint()
            return

        def step(e):
            self.v = start + (target - start) * e
            self.paint()
        self.comp.app.ticker.animate(("tg", id(self)), 0.34, step, ease=ease_out_back)


class ToggleCard(Comp):
    """Card with title, chips, description, notes and a switch - tweaks and live boosts."""
    interactive = True

    def __init__(self, sc, title, desc, chips=(), notes=(), value=False, disabled=False, details=None, info="",
                 on_toggle=None):
        super().__init__(sc)
        self.title, self.desc, self.chips, self.notes = title, desc, list(chips), list(notes)
        self.disabled, self.details, self.on_toggle = disabled, details, on_toggle
        self.info, self.info_col = info, ACCENT_H
        self.applied_on = False
        self.tg = Toggle(value, self.paint)
        self.tg.disabled = disabled
        self._det_hot = False

    def build(self, w, minh):
        a = self.app
        L, RR = px(32), px(96)
        self.bg = self.R(0, 0, w, px(40), px(16), fill=CARD, outline=BORDER)
        self.strip = self.L(px(15), px(18), px(15), px(30), width=px(4), fill=CARD, capstyle="round")
        t = self.T(L, px(15), self.title, a.c_card, TEXT if not self.disabled else MUTED)
        tb = self.bb(t)
        cy = (tb[1] + tb[3]) / 2
        lim = w - RR - px(96)
        x = tb[2] + px(10)
        for k in self.chips:
            x, _ = self.chip_at(k, x, cy, lim)
        x, self.app_chip = self.chip_at("applied", x, cy, lim, "normal" if self.applied_on else "hidden")
        self.det = self.det_box = None
        ix = w - RR
        if self.details:
            self.det = self.T(w - RR, px(15), "Details ›", a.c_small, ACCENT_H, anchor="ne")
            self.det_box = self.bb(self.det)
            ix = self.det_box[0] - px(14)
        self.info_id = self.T(ix, px(15), self.info, a.c_small, self.info_col, anchor="ne")
        y = tb[3] + px(3)
        d = self.T(L, y, self.desc, a.c_body, MUTED, width=w - L - RR)
        y = self.bb(d)[3]
        for text, col in self.notes:
            n = self.T(L, y + px(5), text, a.c_small, col, width=w - L - RR)
            y = self.bb(n)[3]
        nat = max(y + px(15), px(66))
        H = max(nat, minh)
        self.rr(self.bg, 0, 0, w, H, px(16))
        self.co(self.strip, px(15), px(18), px(15), H - px(18))
        self.tg.draw(self, w - px(70), H / 2 - px(12))
        return nat

    def paint(self):
        if not self.built():
            return
        sel = max(0.0, min(1.0, self.tg.v))
        base = lerp_color(BORDER, "#5b34a8", sel)
        self.ic(self.bg, outline=lerp_color(base, BORDER_H, self.hv), fill=lerp_color(CARD, CARD_H, self.hv * 0.7))
        self.ic(self.strip, fill=lerp_color(lerp_color(CARD, CARD_H, self.hv * 0.7), ACCENT, sel))

    def set_info(self, text, color=ACCENT_H):
        self.info, self.info_col = text, color
        if self.built():
            self.ic(self.info_id, text=text, fill=color)

    def motion(self, lx, ly):
        if self.hv < 1 and not getattr(self, "_in", False):
            self._in = True
            self.hover_to(1.0, self.paint)
            self.shine()
        hot = bool(self.det_box) and self.det_box[0] - px(4) <= lx <= self.det_box[2] + px(4) and \
            self.det_box[1] - px(4) <= ly <= self.det_box[3] + px(4)
        if hot != self._det_hot:
            self._det_hot = hot
            self.ic(self.det, fill=PINK if hot else ACCENT_H)
        return "hand2" if hot or not self.disabled else ""

    def leave(self):
        self._in = False
        self.hover_to(0.0, self.paint)
        if self._det_hot and self.det:
            self._det_hot = False
            self.ic(self.det, fill=ACCENT_H)

    def click(self, lx, ly):
        if self._det_hot and self.details:
            self.details()
        elif not self.disabled and self.on_toggle:
            kx, ky = self.x + self.tg.x + px(23), self.y + self.tg.y + px(12)
            self.sc.fx.ring(kx, ky, 40, PINK if not self.tg.on else MUTED, 0.6, 3)
            if not self.tg.on:
                self.sc.fx.emit(kx, ky, n=14, speed=220, life=0.7, size=2.4, grav=90)
            self.on_toggle(not self.tg.on)


class TweakCard(ToggleCard):
    def __init__(self, sc, tw, disabled=False, extra_chip=None):
        app = sc.app
        ok_c, reason, soft = compat(tw)
        if not ok_c:
            disabled, extra_chip = True, extra_chip or "na"
        kinds = (["rec"] if tw.get("rec") else []) + [tw.get("level") or "safe"]
        kinds += [k for k in tw.get("tags", ()) if k in CHIPS and k not in ("common", "uncommon")]
        if tw.get("oneshot"):
            kinds.append("oneshot")
        if tw.get("reboot") and not tw.get("oneshot"):
            kinds.append("reboot")
        if extra_chip:
            kinds.append(extra_chip)
        notes = []
        if tw.get("level") == "experimental" and tw.get("note"):
            notes.append(("ⓘ  " + tw["note"], EXP))
        warn = ([f"Not supported on this PC: {reason}"] if not ok_c else []) + list(soft) + \
            ([tw["warn"]] if tw.get("warn") else [])
        if warn:
            notes.append(("\n".join("⚠  " + x for x in warn), BAD if not ok_c else WARN))
        super().__init__(sc, tw["title"], tw["desc"], kinds, notes, tw["id"] in app.selected, disabled,
                         details=lambda: show_details(app, tw), on_toggle=self._toggle)
        self.tw = tw
        self.applied_on = tw["id"] in app.applied and not tw.get("oneshot")

    def _toggle(self, v):
        self.app.set_selected(self.tw["id"], v, source=self)

    def set_value(self, v, animate=True):
        if bool(v) != self.tg.on:
            self.tg.set(v, animate)

    def set_applied(self, on):
        if self.tw.get("oneshot") or on == self.applied_on:
            return
        self.applied_on = on
        if self.built() and self.app_chip:
            for i in self.app_chip:
                self.ic(i, state="normal" if on else "hidden")
        elif self.built():
            self.redraw()

    def refresh_compat(self):
        if self.disabled or compat(self.tw)[0]:
            return
        self.disabled = self.tg.disabled = True
        if self.tw["id"] in self.app.selected:
            self.app.set_selected(self.tw["id"], False)
        self.redraw()


class CRow(PillHost):
    """Card with a title, optional chips, a few text lines and buttons on the right (Restore, Repair)."""

    def __init__(self, sc, title, lines=(), pills=(), chips=(), icon=None):
        super().__init__(sc)
        self.title, self.lines, self.chips, self.icon = title, list(lines), list(chips), icon
        self.pills = list(pills)

    def build(self, w, minh):
        self._hp = None
        a = self.app
        self.bg = self.R(0, 0, w, 10, px(16), fill=CARD, outline=BORDER)
        pw = 0
        for p in self.pills:
            pw += p.draw(self, 0, 0) + px(8)
        L = px(20)
        if self.icon:
            self.T(px(20), px(14), self.icon, a.c_icon_big, ACCENT_H)
            L = px(56)
        t = self.T(L, px(13), self.title, a.c_card, TEXT)
        tb = self.bb(t)
        x = tb[2] + px(10)
        for k in self.chips:
            x, _ = self.chip_at(k, x, (tb[1] + tb[3]) / 2, w - pw - px(20))
        y = tb[3] + px(2)
        for text, col in self.lines:
            n = self.T(L, y, text, a.c_small, col, width=w - L - pw - px(30))
            y = self.bb(n)[3] + px(1)
        H = max(y + px(13), minh, px(60))
        self.rr(self.bg, 0, 0, w, H, px(16))
        x = w - px(16)
        for p in reversed(self.pills):
            pw_ = p.box[2] - p.box[0]
            x -= pw_
            dy = (H - px(p.h)) / 2
            for i in p.ids:
                self.cv.move(i, x - p.box[0], dy)
            p.box = (x, dy, x + pw_, dy + px(p.h))
            x -= px(8)
        self.paint()
        return H

    def paint(self):
        if self.built():
            self.ic(self.bg, outline=lerp_color(BORDER, BORDER_H, self.hv), fill=lerp_color(CARD, CARD_H, self.hv * 0.7))

    def motion(self, lx, ly):
        if not getattr(self, "_in", False):
            self._in = True
            self.hover_to(1.0, self.paint)
            self.shine()
        return super().motion(lx, ly)

    def leave(self):
        self._in = False
        self.hover_to(0.0, self.paint)
        super().leave()


class CSeg(Comp):
    """Segmented control with a sliding selection pill."""
    interactive = True

    def __init__(self, sc, values, value, command, h=36):
        super().__init__(sc)
        self.values, self.value, self.command, self.h = list(values), value, command, h
        self.sx = None
        self._hot = None

    def build(self, w, minh):
        a = self.app
        H = px(self.h)
        bg = self.R(0, 0, 10, H, H / 2, fill="#1a1130", outline="#34245c")
        self.sel_id = self.R(0, 0, 10, H, H / 2, fill=VIOLET)
        x = px(4)
        self.boxes, self.tids = [], []
        for v in self.values:
            t = self.T(x + px(16), H / 2, v, a.c_btn, MUTED, anchor="w")
            x2 = self.bb(t)[2] + px(16)
            self.boxes.append((x, x2))
            self.tids.append(t)
            x = x2
        self.cw = x + px(4)
        self.rr(bg, 0, 0, self.cw, H, H / 2)
        self.sx = self.boxes[self.values.index(self.value)]
        self._paint_sel()
        self._paint_text()
        return H

    def _paint_sel(self):
        H = px(self.h)
        x1, x2 = self.sx
        self.rr(self.sel_id, x1, px(3), x2, H - px(3), (H - px(6)) / 2)

    def _paint_text(self):
        for v, t in zip(self.values, self.tids):
            self.ic(t, fill="#ffffff" if v == self.value else (TEXT if v == self._hot else MUTED))

    def _idx(self, lx):
        for i, (x1, x2) in enumerate(self.boxes):
            if x1 <= lx < x2:
                return i
        return None

    def motion(self, lx, ly):
        i = self._idx(lx)
        hot = self.values[i] if i is not None else None
        if hot != self._hot:
            self._hot = hot
            self._paint_text()
        return "hand2" if hot else ""

    def leave(self):
        self._hot = None
        if self.built():
            self._paint_text()

    def click(self, lx, ly):
        i = self._idx(lx)
        if i is not None and self.values[i] != self.value:
            self.set(self.values[i])
            self.command(self.value)

    def set(self, v):
        self.value = v
        if not self.built():
            return
        (a1, a2), (b1, b2) = self.sx, self.boxes[self.values.index(v)]
        self._paint_text()

        def step(e):
            self.sx = (a1 + (b1 - a1) * e, a2 + (b2 - a2) * e)
            if self.built():
                self._paint_sel()
        self.app.ticker.animate(("seg", id(self)), 0.32, step, ease=ease_out_back)


class CJob(Comp):
    """Progress of apply / revert / repair jobs: gradient bar with a shimmer + colour-coded live log."""

    def __init__(self, sc, lines=9):
        super().__init__(sc)
        self.lines = lines
        self.logs = []
        self.st_txt, self.st_col, self.pct_txt = "Idle", MUTED, ""
        self.frac, self.shimmer, self.running = 0.0, -1.0, False

    def build(self, w, minh):
        a = self.app
        bg = self.R(0, 0, w, 10, px(16), fill=CARD, outline=BORDER)
        self.st = self.T(px(20), px(16), self.st_txt, a.c_card, self.st_col, width=w - px(110))
        self.pc = self.T(w - px(20), px(16), self.pct_txt, a.c_card, ACCENT_H, anchor="ne")
        by = max(px(46), self.bb(self.st)[3] + px(10))
        bh = px(10)
        self.bx1, self.bx2, self.by, self.bh = px(20), w - px(20), by, bh
        self.R(self.bx1, by, self.bx2, by + bh, bh / 2, fill=TRACK_OFF)
        self.segs = [self.Rect(0, 0, 0, 0, fill=lerp_color(VIOLET, PINK, i / 25)) for i in range(26)]
        self.cap1 = self.O(0, 0, 0, 0, fill=VIOLET)
        self.cap2 = self.O(0, 0, 0, 0, fill=PINK)
        self.shim = self.Rect(0, 0, 0, 0, fill="#f5d0fe", stipple="gray25", state="hidden")
        ly = by + bh + px(16)
        lh = px(19)
        self.R(px(12), ly, w - px(12), ly + self.lines * lh + px(20), px(12), fill=INSET, outline=BORDER)
        self.rows = []
        for i in range(self.lines):
            y = ly + px(10) + i * lh
            self.rows.append((self.T(px(26), y, "", a.c_mono, DIM), self.T(px(100), y, "", a.c_body, MUTED)))
        self.maxch = max(20, int((w - px(130)) / px(6.6)))
        H = ly + self.lines * lh + px(20) + px(14)
        self.rr(bg, 0, 0, w, H, px(16))
        self._bar()
        self._logs()
        return H

    def _bar(self):
        if not self.built():
            return
        x1, x2, y, h = self.bx1, self.bx2, self.by, self.bh
        fw = (x2 - x1) * self.frac
        if fw <= 2:
            for i in self.segs + [self.cap1, self.cap2]:
                self.co(i, 0, 0, 0, 0)
            self.ic(self.shim, state="hidden")
            return
        fw = max(fw, h)
        r = h / 2
        self.co(self.cap1, x1, y, x1 + h, y + h)
        self.co(self.cap2, x1 + fw - h, y, x1 + fw, y + h)
        self.ic(self.cap2, fill=lerp_color(VIOLET, PINK, fw / (x2 - x1)))
        span = max(0.0, fw - h)
        n = len(self.segs)
        for i, s in enumerate(self.segs):
            self.co(s, x1 + r + span * i / n, y, x1 + r + span * (i + 1) / n + 1, y + h)
        if self.running and self.shimmer >= 0:
            sx = x1 - px(90) + (fw + px(90)) * self.shimmer
            a1, a2 = max(x1 + r, sx), min(x1 + fw - r, sx + px(90))
            if a2 > a1:
                self.co(self.shim, a1, y + px(2), a2, y + h - px(2))
                self.ic(self.shim, state="normal")
                return
        self.ic(self.shim, state="hidden")

    def _logs(self):
        if not self.built():
            return
        shown = self.logs[-self.lines:]
        for i, (t1, t2) in enumerate(self.rows):
            if i < len(shown):
                ts, lvl, msg = shown[i]
                self.ic(t1, text=time.strftime("%H:%M:%S", time.localtime(ts)))
                m = msg if len(msg) <= self.maxch else msg[:self.maxch - 1] + "…"
                self.ic(t2, text=m, fill={"info": MUTED, "ok": OK, "warn": WARN, "err": BAD}.get(lvl, MUTED))
            else:
                self.ic(t1, text="")
                self.ic(t2, text="")

    def set_progress(self, frac):
        start, frac = self.frac, max(0.0, min(1.0, frac))

        def step(e):
            self.frac = start + (frac - start) * e
            self._bar()
        self.app.ticker.animate(("prog", id(self)), 0.45, step)

    def set_running(self, on):
        if on == self.running:
            return
        self.running = on
        if on:
            self._loop()

    def _loop(self):
        if not self.running or not self.alive:
            self.shimmer = -1
            self._bar()
            return

        def step(e):
            self.shimmer = e
            self._bar()
        self.app.ticker.animate(("shim", id(self)), 1.3, step, ease=ease_in_out, done=self._loop)

    def add_logs(self, logs):
        if not logs:
            return
        self.logs = (self.logs + [(ts, lvl, msg) for seq, ts, lvl, msg in logs])[-300:]
        self._logs()

    def _status(self, txt, col, pct):
        self.st_txt, self.st_col, self.pct_txt = txt, col, pct
        if self.built():
            self.ic(self.st, text=txt, fill=col)
            self.ic(self.pc, text=pct)

    def show_job(self, job):
        if not job:
            return
        total = max(1, job["total"])
        if job["state"] == "running":
            self.set_running(True)
            verb = "Applying" if job["kind"] == "apply" else "Reverting"
            self._status(f"{verb} {job['done']}/{job['total']}  —  {job['current']}", TEXT,
                         f"{int(job['done'] / total * 100)}%")
            self.set_progress(max(0.03, job["done"] / total))
        else:
            self.set_running(False)
            self._status(f"Finished: {job['ok']} done · {job['skipped']} skipped · {job['failed']} failed",
                         OK if not job["failed"] else WARN, "100%")
            self.set_progress(1.0)


# ---------------------------------------------------------------------------------------------- pages
class Page(ctk.CTkFrame):
    """Every page: one galaxy canvas; the header (title, subtitle, actions) and all content are drawn on it."""

    def __init__(self, master, app, title, subtitle, header=132, seed=1, stars=120):
        super().__init__(master, fg_color=BG, corner_radius=0)
        self.app = app
        self.sc = Scroller(self, app, header=header, seed=seed, stars=stars)
        self.sc.pack(fill="both", expand=True)
        self.cv = cv = self.sc.cv
        self.head = []
        self.title_ids = []
        if title:
            for col in ("#2a0f4f", "#1f0b3a", "#3a1670"):
                self.title_ids.append(cv.create_text(0, 0, text=title, anchor="nw", font=app.c_title, fill=col))
            self.t_main = cv.create_text(0, 0, text=title, anchor="nw", font=app.c_title, fill=TEXT)
            self.t_line = [cv.create_line(0, 0, 0, 0, fill=lerp_color(VIOLET, PINK, i / 5), width=px(3),
                                          capstyle="round") for i in range(5)]
            self.t_sub = cv.create_text(0, 0, text=subtitle, anchor="nw", font=app.c_body, fill=MUTED)
        self.sc.on_layout.append(self._layout_head)
        self.shown_once = False

    def add_head(self, comp):
        self.sc.add_float(comp)
        self.head.append(comp)
        self.sc.relayout_soon()
        return comp

    def head_label(self, text=""):
        return self.add_head(CLabel(self.sc, text, self.app.c_small, MUTED, wrap=False))

    def _layout_head(self, W, H):
        cv, x = self.cv, W - self.sc.padr
        for c in reversed(self.head):
            c.size(0)
            c.moveto(x - c.cw, px(44) - c.hh / 2)
            x -= c.cw + px(10)
        if self.title_ids:
            l = self.sc.padl
            for (dx, dy), i in zip(((0, 3), (2, 1), (-1, 2)), self.title_ids):
                cv.coords(i, l + px(dx), px(26) + px(dy))
            cv.coords(self.t_main, l, px(26))
            for k, i in enumerate(self.t_line):
                cv.coords(i, l + px(2 + k * 9), px(72), l + px(9 + k * 9), px(72))
            cv.coords(self.t_sub, l, px(84))
            cv.itemconfigure(self.t_sub, width=max(px(260), W - self.sc.padr - l - px(24)))

    def frame(self, now, dt):
        self.sc.frame(now, dt)
        if not self.title_ids or self.sc.pos > px(130):
            return
        if due(self, "_tsh", now, 30):
            cv = self.cv
            for k, i in enumerate(self.t_line):
                cv.itemconfigure(i, fill=lerp_color(VIOLET, PINK, 0.5 + 0.5 * math.sin(now * 3.2 - k * 0.75)))
            v = 0.5 + 0.5 * math.sin(now * 1.5)
            for k, i in enumerate(self.title_ids):
                cv.itemconfigure(i, fill=lerp_color("#160828", ("#3b1670", "#2a0f4f", "#5b21b6")[k], v))
            self.app.flush()
        if now > getattr(self, "_spark_t", 0):
            r = self.sc.fx.rnd
            self._spark_t = now + 0.9 + r() * 1.6
            bb = self.cv.bbox(self.t_main)
            if bb:
                self.sc.fx.emit(bb[0] + (bb[2] - bb[0]) * r(), bb[1] + (bb[3] - bb[1]) * r(), n=3, speed=36,
                                life=0.9, size=2.0, grav=-14, cols=("#ffffff", "#f5d0fe", ACCENT_H))

    def on_show(self):
        pass

    def on_status(self, st):
        pass

    def on_selection(self):
        pass


class CategoryPage(Page):
    def __init__(self, master, app, cat):
        title, sub = CATS[cat]
        super().__init__(master, app, title, sub, seed=sum(map(ord, cat)))
        self.cat = cat
        self.ids = [t for t in ORDER if TWEAKS[t]["cat"] == cat]
        self.counter = self.head_label()
        self.add_head(CButtons(self.sc, [Pill("Select all", lambda: self._all(True), h=34),
                                         Pill("Clear", lambda: self._all(False), h=34)]))
        if cat == "fortnite":
            p = app.fortnite
            self.sc.add(CNote(self.sc, ("✔  Fortnite found:  " + p) if p else
                              "⚠  Fortnite was not found. Path-based tweaks (GPU preference, fullscreen "
                              "optimizations) will be skipped.", "#1c0f38" if p else "#2a2010",
                              "#4c2a86" if p else "#5a4518", font=app.c_small), bottom=12)
        for tid in self.ids:
            card = self.sc.add(TweakCard(self.sc, TWEAKS[tid]), bottom=10)
            app.register_card(tid, card)
        self.on_selection()

    def _all(self, v):
        for tid in self.ids:
            self.app.set_selected(tid, v)

    def on_selection(self):
        n = sum(1 for t in self.ids if t in self.app.selected)
        self.counter.set(f"{n} of {len(self.ids)} selected", ACCENT_H if n else MUTED)


class StartupPage(Page):
    def __init__(self, master, app):
        super().__init__(master, app, "Startup Apps",
                         "Everything that launches with Windows. Toggle the ones you want disabled - this uses the same "
                         "switch as Task Manager's Startup tab, so nothing is deleted.", seed=21)
        self.counter = self.head_label()
        self.add_head(CButtons(self.sc, [Pill("↻  Refresh", self.refresh, h=34)]))
        self.cards, self.ids = [], []
        self.refresh()

    def refresh(self):
        for c in self.cards:
            self.app.unregister_card(c.tw["id"], c)
        self.sc.clear()
        self.cards, self.ids = [], []
        items = list_startup()
        if not items:
            self.sc.add_text("No startup entries found.", font=self.app.c_body, fill=MUTED)
        for it in items:
            tw = dict(make_startup_tweak(it["id"]))
            tw["desc"] = it["cmd"] or tw["desc"]
            applied = it["id"] in self.app.applied
            disabled = (not it["enabled"]) and not applied
            card = self.sc.add(TweakCard(self.sc, tw, disabled=disabled,
                                         extra_chip="disabled" if disabled else None), bottom=10)
            self.app.register_card(it["id"], card)
            self.cards.append(card)
            if not disabled:
                self.ids.append(it["id"])
        self.sc.to_top()
        self.on_selection()

    def on_selection(self):
        n = sum(1 for t in self.ids if t in self.app.selected)
        self.counter.set(f"{n} selected to disable", ACCENT_H if n else MUTED)


# ---------------------------------------------------------------------------------------------- home
class Planet:
    """Shaded planet with a ring and an orbiting moon, drawn on the home canvas and animated every frame."""

    def __init__(self, cv):
        self.cv = cv
        self.halo = [cv.create_oval(0, 0, 0, 0, fill=BG, outline="", tags="planet") for _ in range(6)]
        self.ring_back = [cv.create_arc(0, 0, 0, 0, start=0, extent=180, style="arc", outline=c, width=w,
                                        tags="planet") for c, w in (("#4c1d95", px(9)), ("#a78bfa", px(3)))]
        self.body = [cv.create_oval(0, 0, 0, 0, fill=BG, outline="", tags="planet") for _ in range(20)]
        self.band = [cv.create_arc(0, 0, 0, 0, start=200, extent=140, style="arc", outline="#5b21b6", width=px(2),
                                   tags="planet") for _ in range(3)]
        self.ring_front = [cv.create_arc(0, 0, 0, 0, start=180, extent=180, style="arc", outline=c, width=w,
                                         tags="planet") for c, w in (("#6d28d9", px(9)), ("#e9d5ff", px(3)))]
        self.moon_glow = cv.create_oval(0, 0, 0, 0, fill="#2a1450", outline="", tags="planet")
        self.moon = cv.create_oval(0, 0, 0, 0, fill="#f5d0fe", outline="", tags="planet")
        self.spark = [(cv.create_line(0, 0, 0, 0, fill=BG, width=px(1.5), tags="planet"),
                       cv.create_line(0, 0, 0, 0, fill=BG, width=px(1.5), tags="planet")) for _ in range(5)]
        self.orb = [cv.create_oval(0, 0, 0, 0, fill=BG, outline="", tags="planet") for _ in range(34)]
        self.cx = self.cy = self.R = 0
        self.th = 0.4
        self.n = 0

    img = None

    def use_image(self, path, galaxy=None, sky=None):
        """Show the baked planet. It is composited onto the galaxy pixels behind it, so the canvas draws a plain
        opaque image (a fast blit) instead of alpha-blending every frame."""
        cv = self.cv
        try:
            self.src = cv.tk.call("image", "create", "photo", "-file", path)
            self.photo = cv.tk.call("image", "create", "photo")
        except Exception:
            return
        self.galaxy, self.sky = galaxy, sky
        self.pw, self.ph = int(cv.tk.call("image", "width", self.src)), int(cv.tk.call("image", "height", self.src))
        self.img = cv.create_image(self.cx, self.cy, image=self.photo, anchor="center", tags="planet")
        cv.tag_raise(self.img, self.ring_back[-1])
        for i in self.halo + self.body + self.band + self.ring_back + self.ring_front:
            cv.itemconfigure(i, state="hidden")
        for i in self.orb:
            cv.tag_raise(i)
        cv.tag_raise(self.moon_glow)
        cv.tag_raise(self.moon)
        self._front = None
        self._comp_key = None
        self.compose()

    def compose(self):
        if not self.img or not self.R:
            return
        tk = self.cv.tk
        gx, gy = self.cv.coords(self.sky.img)[:2] if self.sky else (0, 0)
        ready = bool(self.galaxy and all(self.galaxy.ready.values()))
        x1, y1 = int(self.cx - self.pw / 2 - gx), int(self.cy - self.ph / 2 - gy)
        key = (x1, y1, ready)
        if key == self._comp_key:
            return
        self._comp_key = key
        try:
            tk.call(self.photo, "blank")
            if ready:
                gimg = self.galaxy.img["page"]
                tk.call(self.photo, "copy", gimg, "-from", max(0, x1), max(0, y1), max(0, x1) + self.pw,
                        max(0, y1) + self.ph, "-to", 0, 0)
            tk.call(self.photo, "copy", self.src, "-compositingrule", "overlay")
        except Exception:
            pass

    @staticmethod
    def _shade(t):
        stops = ("#14072b", "#3b0f74", "#6d28d9", "#a78bfa", "#f3e8ff")
        t = max(0.0, min(0.999, t)) * (len(stops) - 1)
        i = int(t)
        return lerp_color(stops[i], stops[i + 1], t - i)

    def place(self, cx, cy, R):
        cv = self.cv
        self.cx, self.cy, self.R = cx, cy, R
        for k, i in enumerate(self.halo):
            rr = R * (1.40 - k * 0.07)
            cv.coords(i, cx - rr, cy - rr, cx + rr, cy + rr)
            cv.itemconfigure(i, fill=lerp_color(BG, "#5b21b6", 0.06 + 0.05 * k))
        n = len(self.body)
        for k, i in enumerate(self.body):
            t = k / (n - 1)
            r = R * (1 - 0.82 * t)
            ox = oy = -R * 0.36 * t
            cv.coords(i, cx + ox - r, cy + oy - r, cx + ox + r, cy + oy + r)
            cv.itemconfigure(i, fill=self._shade(t ** 1.25))
        for k, i in enumerate(self.band):
            rr = R * (0.55 + 0.17 * k)
            cv.coords(i, cx - rr * 1.25, cy - rr * 0.55 + R * 0.12, cx + rr * 1.25, cy + rr * 0.55 + R * 0.12)
        for ids in (self.ring_back, self.ring_front):
            for i in ids:
                cv.coords(i, cx - R * 1.95, cy - R * 0.46, cx + R * 1.95, cy + R * 0.46)
        if self.img:
            cv.coords(self.img, cx, cy)
        cv.tag_raise("planet")
        if self.img:
            for i in self.halo + self.body + self.band + self.ring_back + self.ring_front:
                cv.itemconfigure(i, state="hidden")
            self.compose()

    def frame(self, now, dt):
        if not self.R:
            return
        cv, cx, cy, R = self.cv, self.cx, self.cy, self.R
        self.n += 1
        self.th += dt * 0.55
        a, b = R * 2.45, R * 0.62
        mx, my = cx + a * math.cos(self.th), cy + b * math.sin(self.th)
        front = math.sin(self.th) > 0
        mr = R * (0.13 + 0.03 * math.sin(self.th))
        cv.coords(self.moon_glow, mx - mr * 2.1, my - mr * 2.1, mx + mr * 2.1, my + mr * 2.1)
        cv.coords(self.moon, mx - mr, my - mr, mx + mr, my + mr)
        if self.img:
            self.compose()
            hid = not front and (mx - cx) ** 2 + (my - cy) ** 2 < (R * 1.02 + mr) ** 2
            cv.itemconfigure(self.moon, state="hidden" if hid else "normal")
            cv.itemconfigure(self.moon_glow, state="hidden" if hid else "normal")
        elif front != getattr(self, "_front", None):
            self._front = front
            if front:
                cv.tag_raise(self.moon_glow)
                cv.tag_raise(self.moon)
            else:
                cv.tag_lower(self.moon, self.halo[0])
                cv.tag_lower(self.moon_glow, self.moon)
        cols = ("#f5d0fe", "#c4b5fd", "#a5f3fc", "#ffffff", "#f0abfc")
        no = len(self.orb)
        for k, i in enumerate(self.orb):
            a = now * 0.55 + k * 6.2832 / no
            z = math.sin(a)
            ox, oy = cx + math.cos(a) * R * 2.18, cy + z * R * 0.52 - math.cos(a) * R * 0.08
            s = px(1.2 + 1.6 * (z + 1) / 2 + (0.8 if k % 5 == 0 else 0))
            cv.coords(i, ox - s, oy - s, ox + s, oy + s)
            cv.itemconfigure(i, fill=lerp_color(BG, cols[k % 5], 0.25 + 0.75 * (z + 1) / 2))
            if self.img:
                behind = z < 0 and (ox - cx) ** 2 + (oy - cy) ** 2 < (R * 0.98) ** 2
                cv.itemconfigure(i, state="hidden" if behind else "normal")
        if not due(self, "_spk", now, 24):
            return
        pulse = 0.5 + 0.5 * math.sin(now * 1.3)
        for k, i in enumerate(() if self.img else self.halo):
            if k in (0, 2, 4):
                cv.itemconfigure(i, fill=lerp_color(BG, "#6d28d9", (0.05 + 0.05 * k) * (0.75 + 0.5 * pulse)))
        for k, (l1, l2) in enumerate(self.spark):
            ang = k * 1.9
            sx, sy = cx + math.cos(ang) * R * (1.7 + 0.3 * (k % 2)), cy + math.sin(ang) * R * (1.15 + 0.2 * k % 2)
            v = max(0.0, math.sin(now * (1.1 + k * 0.37) + k))
            s = px(3 + 6 * v)
            cv.coords(l1, sx - s, sy, sx + s, sy)
            cv.coords(l2, sx, sy - s, sx, sy + s)
            col = lerp_color(BG, "#f5d0fe", v)
            cv.itemconfigure(l1, fill=col)
            cv.itemconfigure(l2, fill=col)


class HoverCard(Comp):
    """Card background with an eased glowing border; subclasses draw the content."""
    interactive = True
    glow = BORDER_H
    radius = 16

    def card_bg(self, w):
        self.bg = self.R(0, 0, w, 10, px(self.radius), fill=CARD, outline=BORDER)
        return self.bg

    def finish(self, w, nat, minh):
        H = max(nat, minh)
        self.rr(self.bg, 0, 0, w, H, px(self.radius))
        self.paint()
        return nat

    def paint(self):
        if self.built():
            self.ic(self.bg, outline=lerp_color(BORDER, self.glow, self.hv), fill=lerp_color(CARD, CARD_H, self.hv * 0.7))
            self.paint_extra()

    def paint_extra(self):
        pass

    def motion(self, lx, ly):
        if not getattr(self, "_in", False):
            self._in = True
            self.hover_to(1.0, self.paint)
            self.shine()
        return "hand2" if getattr(self, "on_click", None) else ""

    def leave(self):
        self._in = False
        self.hover_to(0.0, self.paint)

    def click(self, lx, ly):
        if getattr(self, "on_click", None):
            self.on_click()


class ProfileCard(HoverCard):
    def __init__(self, sc, key, name, desc):
        super().__init__(sc)
        self.key, self.name, self.desc = key, name, desc
        self.on_click = lambda: self.app.apply_profile(key)

    def build(self, w, minh):
        a = self.app
        self.card_bg(w)
        self.ic_id = self.T(px(18), px(15), PROFILE_ICONS.get(self.key, ""), a.c_icon_big, ACCENT_H)
        t = self.T(px(50), px(15), self.name, a.c_card, TEXT)
        self.go = self.T(w - px(18), px(16), "Use ›", a.c_small, DIM, anchor="ne")
        d = self.T(px(18), self.bb(t)[3] + px(8), self.desc, a.c_small, MUTED, width=w - px(36))
        return self.finish(w, self.bb(d)[3] + px(16), minh)

    def paint_extra(self):
        self.ic(self.go, fill=lerp_color(DIM, ACCENT_H, self.hv))
        self.ic(self.ic_id, fill=lerp_color(ACCENT_H, PINK, self.hv))


class OptionTile(HoverCard):
    radius = 18

    def __init__(self, sc, key, title, icon):
        super().__init__(sc)
        self.key, self.title, self.icon = key, title, icon
        self.col = TILE_COLORS.get(key, ACCENT_H)
        self.glow = self.col
        self.on_click = lambda: self.app.show(key)
        self.st_txt, self.st_col = "", DIM
        self.update_stat()

    def build(self, w, minh):
        a, c = self.app, self.col
        self.card_bg(w)
        self.badge = self.R(px(16), px(16), px(60), px(60), px(13), fill=lerp_color(CARD, c, 0.16))
        self.T(px(38), px(38), self.icon, a.c_icon_big, c, anchor="center")
        t = self.T(px(16), px(72), self.title, a.c_card, TEXT)
        desc = CATS[self.key][1].split(". ")[0].rstrip(".") + "." if self.key in CATS else TILE_INFO.get(self.key, "")
        d = self.T(px(16), self.bb(t)[3] + px(3), desc, a.c_small, MUTED, width=w - px(32))
        self.st = self.T(px(16), self.bb(d)[3] + px(9), self.st_txt, a.c_small, self.st_col)
        return self.finish(w, self.bb(self.st)[3] + px(16), minh)

    def paint_extra(self):
        self.ic(self.badge, fill=lerp_color(lerp_color(CARD, self.col, 0.16), lerp_color(CARD, self.col, 0.36), self.hv))

    def update_stat(self):
        a, k = self.app, self.key
        if k in CATS:
            ids = [t for t in ORDER if TWEAKS[t]["cat"] == k]
            ns = sum(1 for t in ids if t in a.selected)
            na = sum(1 for t in ids if t in a.applied)
            txt = f"{len(ids)} tweaks" + (f"  ·  {ns} selected" if ns else "") + (f"  ·  {na} on" if na else "")
            col = ACCENT_H if ns else DIM
        elif k == "apply":
            txt, col = (f"{len(a.selected)} ready to apply", ACCENT_H) if a.selected else ("nothing selected", DIM)
        elif k == "restore":
            txt, col = f"{len(a.applied)} applied", OK if a.applied else DIM
        elif k == "live":
            on = sum(1 for v in ((a.engine_status or {}).get("live") or {}).values() if v)
            txt, col = (f"{on} boost{'s' if on != 1 else ''} running", OK) if on else ("all off", DIM)
        else:
            txt, col = "open ›", DIM
        self.st_txt, self.st_col = txt, col
        if self.built():
            self.ic(self.st, text=txt, fill=col)


class StatTile(HoverCard):
    def __init__(self, sc, caption, kind=None):
        super().__init__(sc)
        self.caption, self.kind = caption, kind
        self.val_txt, self.sub_txt = "—", ""
        self.num, self.bar_v, self.hist = None, 0.0, []

    def build(self, w, minh):
        a = self.app
        self.card_bg(w)
        self.T(px(18), px(15), self.caption, a.c_chip, DIM)
        self.val = self.T(px(18), px(30), self.val_txt, a.c_big, TEXT)
        self.sub = self.T(px(18), self.bb(self.val)[3] + px(1), self.sub_txt, a.c_small, MUTED, width=w - px(36))
        gy = self.bb(self.sub)[3] + px(10)
        gh = px(28)
        self.g = (px(18), gy, w - px(18), gy + gh)
        x1, y1, x2, y2 = self.g
        self.gi = []
        if self.kind == "bar":
            ym = (y1 + y2) / 2
            self.R(x1, ym - px(4), x2, ym + px(4), px(4), fill=TRACK_OFF)
            self.gi = [self.Rect(0, 0, 0, 0, fill=lerp_color(VIOLET, ACCENT_H, i / 15)) for i in range(16)]
        elif self.kind == "spark":
            self.area = self.cv.create_polygon(0, 0, 0, 0, 0, 0, fill="#22113f", outline="", tags=(self.tag,))
            self.line = self.cv.create_line(0, 0, 0, 0, fill=ACCENT_H, width=max(1, px(2)), tags=(self.tag,))
            self.dot = self.O(0, 0, 0, 0, fill=PINK)
        elif self.kind == "dots":
            step = (x2 - x1) / 24
            ym = (y1 + y2) / 2
            self.gi = [self.O(x1 + i * step, ym - px(2.5), x1 + i * step + px(5), ym + px(2.5), fill=TRACK_OFF)
                       for i in range(24)]
        self.draw_graph()
        return self.finish(w, y2 + px(16), minh)

    def draw_graph(self):
        if not self.built():
            return
        x1, y1, x2, y2 = self.g
        ym = (y1 + y2) / 2
        if self.kind == "bar":
            fw = max(px(8), (x2 - x1) * self.bar_v)
            n = len(self.gi)
            for i, r in enumerate(self.gi):
                self.co(r, x1 + fw * i / n, ym - px(4), x1 + fw * (i + 1) / n + 1, ym + px(4))
                self.ic(r, fill=lerp_color(VIOLET, PINK if self.bar_v > 0.85 else ACCENT_H, i / n))
        elif self.kind == "spark" and len(self.hist) > 1:
            n = 40
            step = (x2 - x1) / (n - 1)
            off = n - len(self.hist)
            pts = []
            for i, v in enumerate(self.hist):
                pts += [x1 + (off + i) * step, y2 - 2 - (y2 - y1 - 4) * v / 100.0]
            self.co(self.area, *([pts[0], y2] + pts + [pts[-2], y2]))
            self.co(self.line, *pts)
            self.co(self.dot, pts[-2] - px(3), pts[-1] - px(3), pts[-2] + px(3), pts[-1] + px(3))
        elif self.kind == "dots":
            on = int(self.bar_v * 24)
            for i, o in enumerate(self.gi):
                self.ic(o, fill=lerp_color(VIOLET, PINK, i / 24) if i < on else TRACK_OFF)

    def set_value_text(self, txt):
        self.val_txt = txt
        if self.built():
            self.ic(self.val, text=txt)

    def set_sub(self, txt):
        if txt != self.sub_txt:
            self.sub_txt = txt
            if self.built():
                self.ic(self.sub, text=txt)

    def set_number(self, v, fmt="{:.0f}"):
        start = self.num if self.num is not None else v
        self.num = v
        self.app.ticker.animate(("num", id(self)), 0.7, lambda e: self.set_value_text(fmt.format(start + (v - start) * e)))

    def set_bar(self, frac):
        start = self.bar_v

        def step(e):
            self.bar_v = start + (frac - start) * e
            self.draw_graph()
        self.app.ticker.animate(("bar", id(self)), 0.6, step)

    def push(self, v):
        self.hist = (self.hist + [v])[-40:]
        self.draw_graph()


class KVCard(HoverCard):
    def __init__(self, sc, caption, rows):
        super().__init__(sc)
        self.caption = caption
        self.rows = [[k, v, TEXT] for k, v in rows]
        self.ids = {}

    def build(self, w, minh):
        a = self.app
        self.card_bg(w)
        self.T(px(20), px(16), self.caption, a.c_chip, DIM)
        y = px(38)
        for k, v, col in self.rows:
            self.T(px(20), y, k, a.c_body, MUTED)
            vi = self.T(px(170), y, v, a.c_body, col, width=w - px(190))
            self.ids[k] = vi
            y = max(y + px(22), self.bb(vi)[3] + px(4))
        return self.finish(w, y + px(12), minh)

    def set(self, k, v, col=TEXT):
        for r in self.rows:
            if r[0] == k:
                if r[1] == v and r[2] == col:
                    return
                r[1], r[2] = v, col
        if self.built() and k in self.ids:
            self.ic(self.ids[k], text=v, fill=col)


class HomePage(Page):
    def __init__(self, master, app):
        super().__init__(master, app, "", "", header=304, seed=3, stars=150)
        cv, sc = self.cv, self.sc
        self.kicker = cv.create_text(0, 0, text="✦  G A L A X Y   E D I T I O N", anchor="nw", font=app.c_chip,
                                     fill=ACCENT_H)
        self.glow = [cv.create_text(0, 0, text="2DEV  2WEEKS", anchor="nw", font=app.c_hero, fill=c)
                     for c in ("#1f0b3a", "#2a0f4f", "#3a1670", "#2a0f4f")]
        self.h1 = cv.create_text(0, 0, text="2DEV", anchor="nw", font=app.c_hero, fill=TEXT)
        self.h2 = cv.create_text(0, 0, text="2WEEKS", anchor="nw", font=app.c_hero, fill=ACCENT_H)
        self.tagl = cv.create_text(0, 0, anchor="nw", font=app.c_body, fill=MUTED,
                                   text="Windows & Fortnite optimizer. Every change is explained, measured, verified and "
                                        "reversible - pick a profile or jump into any section below.")
        self.stat = cv.create_text(0, 0, anchor="nw", font=app.c_small, fill=DIM, text="●  starting…")
        self.planet = Planet(cv)
        if app.galaxy.planet_file:
            self.planet.use_image(app.galaxy.planet_file, app.galaxy, self.sc.sky)
        self.hero = sc.add_float(CButtons(sc, [Pill("★  Select recommended", self._select_rec, "primary", 44),
                                               Pill("Review & apply  →", lambda: app.show("apply"), h=44),
                                               Pill("Deep analysis", lambda: app.show("system"), h=44)], gap=10))
        sc.on_layout.append(self._layout_hero)
        sc.add_text("OPTIMIZATION PROFILES   ·   picks only what this PC supports, never experimental", top=4)
        sc.add_grid([ProfileCard(sc, k, n, d) for k, (n, d, _) in PROFILES.items()], 3, gap=12, bottom=10)
        sc.add(CButtons(sc, [Pill("Save selection as Custom", app.save_custom, h=32)]), bottom=6)
        sc.add_text("EVERYTHING IN ONE PLACE", top=16)
        self.tiles = [OptionTile(sc, e[0], e[1], e[2]) for e in NAV if not isinstance(e, str) and e[0] != "home"]
        sc.add_grid(self.tiles, 4, gap=12, bottom=8)
        sc.add_text("LIVE SYSTEM", top=16)
        self.t_proc = StatTile(sc, "PROCESSES", "dots")
        self.t_cpu = StatTile(sc, "CPU LOAD", "spark")
        self.t_mem = StatTile(sc, "MEMORY", "bar")
        self.t_up = StatTile(sc, "UPTIME", None)
        sc.add_grid([self.t_proc, self.t_cpu, self.t_mem, self.t_up], 4, gap=12, bottom=12)
        si = app.sysinfo
        self.sysc = sc.add(KVCard(sc, "SYSTEM", [
            ("Processor", f"{si['cpu']}  ·  {si['threads']} threads"), ("Graphics", si["gpu"]),
            ("Windows", si["os"]), ("Memory", fmt_bytes(si["ram"]) + " installed"),
            ("Fortnite", app.fortnite or "Not found"), ("Status", "Starting…"), ("Optimizations", "")]), bottom=12)
        sc.add_text(f"✦  crafted by {CREDIT}   ·   {APP_NAME} v{VERSION}   ·   nothing changes until "
                    "you press Apply", top=6, font=app.c_small, fill=DIM)
        self.proc_base = None
        self.update_counts()

    def _layout_hero(self, W, H):
        cv, l = self.cv, self.sc.padl
        R = px(72)
        pcx = W - self.sc.padr - px(150)
        cv.coords(self.kicker, l, px(34))
        y = px(56)
        for (dx, dy), i in zip(((0, 4), (3, 1), (-2, 2), (1, -1)), self.glow):
            cv.coords(i, l + px(dx), y + px(dy))
        cv.coords(self.h1, l, y)
        bb = cv.bbox(self.h1)
        cv.coords(self.h2, (bb[2] if bb else l) + px(14), y)
        cv.coords(self.tagl, l, px(128))
        cv.itemconfigure(self.tagl, width=max(px(280), pcx - R * 2.3 - l))
        tb = cv.bbox(self.tagl)
        cv.coords(self.stat, l, (tb[3] if tb else px(170)) + px(10))
        self.hero.size(0)
        self.hero.moveto(l, px(222))
        self.planet.place(pcx, px(148), R)

    def frame(self, now, dt):
        super().frame(now, dt)
        self.planet.frame(now, dt)
        self.app.flush()
        if not due(self, "_glow", now, 30):
            return
        v = 0.5 + 0.5 * math.sin(now * 1.6)
        for k, i in enumerate(self.glow):
            self.cv.itemconfigure(i, fill=lerp_color("#1a0933", "#5b21b6" if k == 2 else "#3b1670", v))
        self.cv.itemconfigure(self.h2, fill=lerp_color(ACCENT_H, "#f0abfc", 0.5 + 0.5 * math.sin(now * 0.9)))
        self.cv.itemconfigure(self.kicker, fill=lerp_color(ACCENT_H, CYAN, 0.5 + 0.5 * math.sin(now * 0.7 + 1)))
        p = self.hero.pills[0]
        if p.v < 0.01:
            p.paint(lerp_color(VIOLET, "#b05cff", v))

    def _select_rec(self):
        n = 0
        for tid in ORDER:
            tw = TWEAKS[tid]
            if tw.get("rec") and tid not in self.app.selected and compat(tw)[0] and tw["cat"] != "tools":
                self.app.set_selected(tid, True)
                n += 1
        total = sum(1 for t in ORDER if TWEAKS[t].get("rec"))
        self.app.toast(f"{total} recommended optimizations selected" + (f" ({n} new)" if n else ""), "ok")

    def on_stats(self, s):
        if self.proc_base is None:
            self.proc_base = s["procs"]
        self.t_proc.set_number(s["procs"])
        d = s["procs"] - self.proc_base
        self.t_proc.set_sub(f"{self.proc_base} when the app opened" + (f"  ({d:+d})" if d else ""))
        self.t_proc.set_bar(min(1.0, s["procs"] / 300.0))
        self.t_cpu.set_number(s["cpu"], "{:.0f}%")
        self.t_cpu.set_sub("last 60 seconds")
        self.t_cpu.push(s["cpu"])
        self.t_mem.set_number(s["mem_pct"], "{:.0f}%")
        self.t_mem.set_sub(f"{fmt_bytes(s['mem_used'])} of {fmt_bytes(s['mem_total'])}")
        self.t_mem.set_bar(s["mem_pct"] / 100.0)
        self.t_up.set_value_text(fmt_uptime(s["uptime"]))
        self.t_up.set_sub("since last restart")

    def on_status(self, st):
        if st:
            adm = st.get("admin")
            self.sysc.set("Status", f"Running (v{st['version']})" + ("" if adm else "  —  not admin"),
                          OK if adm else WARN)
            self.cv.itemconfigure(self.stat, fill=OK if adm else WARN,
                                  text="●  Running with administrator rights" if adm else
                                  "●  Not admin - Windows will ask for permission when you apply")
        else:
            self.sysc.set("Status", "Not ready", BAD)
        self.update_counts()

    def update_counts(self):
        self.sysc.set("Optimizations", f"{len(self.app.applied)} applied  ·  {len(self.app.selected)} selected")
        for t in self.tiles:
            t.update_stat()

    def on_selection(self):
        self.update_counts()


# ---------------------------------------------------------------------------------------------- apply / restore / live
class ApplyOptions(PillHost):
    def __init__(self, sc, page):
        super().__init__(sc)
        self.page = page
        self.tg = Toggle(sc.app.ui_prefs.get("restore_point", True))
        self.summary = ""
        self.pills = [Pill("⚡  Apply optimizations", page._apply, "primary", 46),
                      Pill("Clear", page._clear, h=46)]

    def build(self, w, minh):
        self._hp = None
        a = self.app
        bg = self.R(0, 0, w, 10, px(16), fill=CARD, outline=BORDER)
        self.T(px(20), px(16), "OPTIONS", a.c_chip, DIM)
        self.tg.draw(self, px(20), px(40))
        self.tl = self.T(px(78), px(52), "Create a System Restore point first", a.c_body, TEXT, anchor="w")
        s = self.T(px(20), px(80), self.summary, a.c_small, MUTED, width=w - px(40))
        y = self.bb(s)[3] + px(16)
        x = px(20)
        for p in self.pills:
            x += p.draw(self, x, y) + px(8)
        H = y + px(46) + px(20)
        self.rr(bg, 0, 0, w, H, px(16))
        return H

    def _on_toggle(self, lx, ly):
        tb = self.bb(self.tl)
        return self.tg.hit(lx, ly) or (tb[0] <= lx <= tb[2] and tb[1] - px(4) <= ly <= tb[3] + px(4))

    def motion(self, lx, ly):
        if self._on_toggle(lx, ly):
            self.pill_motion(-1, -1)
            return "hand2"
        return super().motion(lx, ly)

    def click(self, lx, ly):
        if self._on_toggle(lx, ly):
            self.tg.set(not self.tg.on)
            self.app.set_pref("restore_point", self.tg.on)
        else:
            super().click(lx, ly)


class SelList(Comp):
    """The selected items, grouped by section: click a name for details, the cross removes it."""
    interactive = True

    def __init__(self, sc):
        super().__init__(sc)
        self.ids = []
        self.rows = []
        self._hot = None

    def build(self, w, minh):
        a = self.app
        bg = self.R(0, 0, w, 10, px(16), fill=CARD, outline=BORDER)
        self.T(px(20), px(16), f"SELECTED  ·  {len(self.ids)}", a.c_chip, DIM)
        self.hl = self.R(0, 0, 0, 0, px(8), fill=CARD_H, state="hidden")
        y = px(40)
        self.rows = []
        if not self.ids:
            self.T(px(20), y, "Your selection is empty. Pick a profile on Home or optimizations from the sections "
                              "on the left.", a.c_body, DIM, width=w - px(40))
            y += px(40)
        last = None
        rh = px(30)
        for tid in self.ids:
            tw = get_tweak(tid)
            if not tw:
                continue
            if tw["cat"] != last:
                self.T(px(20), y + (px(8) if last else 0), cat_name(tw["cat"]).upper(), a.c_chip, ACCENT_H)
                y += px(26) if last else px(18)
                last = tw["cat"]
            ok = compat(tw)[0]
            t = self.T(px(20), y + rh / 2, tw["title"], a.c_body, TEXT if ok else DIM, anchor="w")
            x = self.T(w - px(22), y + rh / 2, "✕", a.c_body, DIM, anchor="e")
            rx = w - px(54)
            if tw.get("reboot") and not tw.get("oneshot"):
                r = self.T(rx, y + rh / 2, "restart", a.c_small, WARN, anchor="e")
                rx = self.bb(r)[0] - px(10)
            lvl = tw.get("level") or "safe"
            if lvl != "safe":
                self.T(rx, y + rh / 2, lvl, a.c_small, WARN if lvl == "advanced" else EXP, anchor="e")
            self.rows.append({"tw": tw, "y": y, "t": t, "x": x, "col": TEXT if ok else DIM})
            y += rh
        H = max(y + px(14), minh)
        self.rr(bg, 0, 0, w, H, px(16))
        self.cv.tag_raise(self.hl, bg)
        self._hot = None
        return H

    def _row(self, ly):
        rh = px(30)
        return next((r for r in self.rows if r["y"] <= ly < r["y"] + rh), None)

    def motion(self, lx, ly):
        r = self._row(ly)
        part = None if not r else ("x" if lx > self.w - px(46) else "t")
        hot = (id(r), part) if r else None
        if hot != self._hot:
            self._paint(False)
            self._hot = hot
            self._cur = (r, part)
            self._paint(True)
        return "hand2" if r else ""

    def _paint(self, on):
        if not self._hot or not self.built():
            if not on:
                self.ic(self.hl, state="hidden")
            return
        r, part = self._cur
        if on:
            self.rr(self.hl, px(10), r["y"], self.w - px(10), r["y"] + px(30), px(8))
            self.ic(self.hl, state="normal")
            self.ic(r["x"], fill=BAD if part == "x" else DIM)
            self.ic(r["t"], fill=ACCENT_H if part == "t" else r["col"])
        else:
            self.ic(self.hl, state="hidden")
            self.ic(r["x"], fill=DIM)
            self.ic(r["t"], fill=r["col"])

    def leave(self):
        self._paint(False)
        self._hot = None

    def click(self, lx, ly):
        r = self._row(ly)
        if not r:
            return
        if lx > self.w - px(46):
            self.app.set_selected(r["tw"]["id"], False)
        else:
            show_details(self.app, r["tw"])


class ApplyPage(Page):
    def __init__(self, master, app):
        super().__init__(master, app, "Apply",
                         "Review your selection and apply everything in one go. The work keeps running in the background, "
                         "so you can close this window at any time.", seed=31)
        self.opts = self.sc.add(ApplyOptions(self.sc, self), bottom=12)
        self.banner = None
        self.list = self.sc.add(SelList(self.sc), bottom=12)
        self.job = self.sc.add(CJob(self.sc, lines=9))
        self._dirty = True
        self.on_selection()

    def _hide_banner(self):
        if self.banner:
            self.sc.remove(self.banner)
            self.banner = None

    def show_banner(self):
        if not self.banner:
            self.banner = CNote(self.sc, "⚠  Restart your PC to finish applying these optimizations.", "#2a1d0c",
                                "#5a4518", TEXT, [Pill("Restart now", self.app.restart_pc, "primary", 34),
                                                  Pill("Later", self._hide_banner, h=34)], font=self.app.c_card)
            self.sc.add(self.banner, bottom=12, index=1)

    def _clear(self):
        self.app.clear_selection()

    def _apply(self):
        ids = sorted(self.app.selected, key=order_key)
        if not ids:
            self.app.toast("Select at least one optimization first.", "warn")
            return
        if not self.app.engine_online:
            self.app.toast("Still starting up, try again in a second.", "err")
            return
        self.opts.pills[0].enabled = False
        self.opts.redraw()

        def done(res):
            self.opts.pills[0].enabled = True
            self.opts.redraw()
            if res and res.get("ok"):
                self.app.toast(f"Applying {len(ids)} optimizations…", "info")
                self.app.clear_selection()
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("apply", done, ids=ids, restore_point=self.opts.tg.on)

    def on_show(self):
        if self._dirty:
            self._rebuild()

    def _rebuild(self):
        self._dirty = False
        self.list.ids = sorted(self.app.selected, key=order_key)
        self.list.redraw()

    def on_selection(self):
        self._dirty = True
        if self.app.current == "apply":
            self._rebuild()
        n = len(self.app.selected)
        reboot = sum(1 for t in self.app.selected if (get_tweak(t) or {}).get("reboot"))
        sel = [get_tweak(t) for t in self.app.selected if get_tweak(t)]
        notes = []
        bad = [t["title"] for t in sel if not compat(t)[0]]
        if bad:
            notes.append(f"⚠ {len(bad)} not supported on this PC - they will be skipped.")
        adv = sum(1 for t in sel if t.get("level") == "advanced")
        exp = sum(1 for t in sel if t.get("level") == "experimental")
        if adv or exp:
            notes.append(f"⚠ {adv} advanced / {exp} experimental - click their names to read the trade-offs.")
        for t in sel:
            g = t.get("group")
            if g:
                other = [o for o in self.app.applied if o != t["id"] and (get_tweak(o) or {}).get("group") == g]
                if other:
                    notes.append(f"⚠ '{t['title']}' needs '{get_tweak(other[0])['title']}' reverted first "
                                 "(Restore page).")
        if not is_admin() and any(needs_admin(t) for t in sel):
            notes.append("⚠ Windows will ask for administrator permission when you press Apply - the admin part "
                         "runs in a short hidden helper that closes when it's done.")
        self.opts.summary = ((f"{n} item(s) will be applied. {reboot} of them need a restart to take effect. "
                              "Originals are saved so you can revert any of them later. Click any name below to see "
                              "exactly what it changes." + ("\n" + "\n".join(notes) if notes else ""))
                             if n else "Nothing selected yet. Pick a profile on Home or optimizations from the "
                                       "sections on the left.")
        self.opts.pills[0].text = f"⚡  Apply {n} optimization{'s' if n != 1 else ''}" if n else \
            "⚡  Apply optimizations"
        self.opts.redraw()


class RestorePage(Page):
    def __init__(self, master, app):
        super().__init__(master, app, "Restore",
                         "Every applied optimization saved the original setting first. Revert one, or everything.",
                         seed=41)
        self.head_btns = self.add_head(CButtons(self.sc, [
            Pill("Verify applied", self._verify, h=34), Pill("Export backup", lambda: export_backup(app), h=34),
            Pill("↺  Revert everything", self._revert_all, "danger", 34)]))
        self.vstat = {}
        self.job = CJob(self.sc, lines=6)
        self._sig = None
        self.rebuild()

    def rebuild(self):
        applied = self.app.applied
        sig = (tuple(sorted(applied)), tuple(sorted(self.vstat.items())))
        if sig == self._sig:
            return
        self._sig = sig
        self.sc.clear(keep=(self.job,))
        ids = sorted(applied, key=order_key)
        self.head_btns.set(2, enabled=bool(ids))
        if not ids:
            self.sc.add(CNote(self.sc, "↺   Nothing to restore - no optimizations are applied.", CARD, BORDER,
                              MUTED), bottom=12)
        vs_txt = {"active": "✔ verified: active", "partial": "⚠ partially active - something changed it back",
                  "inactive": "✖ no longer active - revert and apply again",
                  "unchecked": "– not checkable automatically"}
        vs_col = {"active": OK, "partial": WARN, "inactive": BAD, "unchecked": DIM}
        for tid in ids:
            tw = get_tweak(tid)
            if not tw:
                continue
            when = time.strftime("%d %b %Y, %H:%M", time.localtime(applied[tid]))
            lines = [(f"{cat_name(tw['cat'])}  ·  applied {when}", MUTED)]
            vs = self.vstat.get(tid)
            if vs:
                lines.append((vs_txt[vs], vs_col[vs]))
            self.sc.add(CRow(self.sc, tw["title"], lines, [Pill("Revert", lambda t=tid: self._revert([t]), h=32)]),
                        bottom=10)
        self.sc.add(self.job, top=6)

    def _revert(self, ids):
        if not self.app.engine_online:
            self.app.toast("Still starting up, try again in a second.", "err")
            return

        def done(res):
            if res and res.get("ok"):
                self.app.toast(f"Reverting {len(ids)} item(s)…", "info")
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("revert", done, ids=ids)

    def _verify(self):
        ids = list(self.app.applied)
        if not ids:
            self.app.toast("Nothing is applied.", "info")
            return
        self.app.toast("Re-reading the live settings…", "info")

        def done(res):
            if isinstance(res, Exception):
                self.app.toast(f"Verify failed: {res}", "err")
                return
            self.vstat = res
            self.rebuild()
            bad = sum(1 for v in res.values() if v in ("partial", "inactive"))
            self.app.toast(f"{len(res)} checked: " + (f"{bad} changed back since applying." if bad else
                                                      "everything checkable is still active."),
                           "warn" if bad else "ok", 5)
        self.app.bg(lambda: {t: verify_tweak(get_tweak(t))[0] for t in ids if get_tweak(t)}, done)

    def _revert_all(self):
        ids = sorted(self.app.applied, key=order_key, reverse=True)
        if ids and ask(self.app, "Revert everything?", f"All {len(ids)} applied optimizations go back to their "
                                                       "original settings.", "Revert all", danger=True):
            self._revert(ids)

    def on_show(self):
        self.rebuild()

    def on_status(self, st):
        if self.app.current == "restore":
            self.rebuild()


class LivePage(Page):
    FEATURES = [
        ("timer", "0.5 ms timer resolution",
         "Holds Windows' system timer at its finest resolution while the app runs. Sleep() calls in games and drivers "
         "wake up on time, which smooths frame pacing and input. Released instantly when turned off."),
        ("fn_boost", "Fortnite priority booster",
         "Watches for FortniteClient-Win64-Shipping.exe and raises it to High priority the moment it starts."),
        ("bg_deprio", "Background de-prioritizer",
         "While Fortnite runs, known background apps (OneDrive, Teams, Steam/Epic web helpers, Widgets...) drop to "
         "Below Normal priority. Restored automatically when you close the game."),
        ("standby", "Smart standby-memory cleaner (experimental)",
         "While Fortnite runs, empties the standby list only when free RAM drops under 1 GB. Standby memory is a "
         "cache, so this only helps low-RAM systems that actually stutter - benchmark before keeping it on."),
        ("bg_close", "Auto-close background apps while gaming",
         "While Fortnite runs, keeps ending Widgets, Phone Link, Game Bar, OneDrive, updaters and similar helpers "
         "the moment they pop up. Never touches Epic, anti-cheat, Discord, browsers or Teams."),
    ]

    def __init__(self, master, app):
        super().__init__(master, app, "Live Booster",
                         "Real-time boosts that run in the background. These apply instantly - no restart needed - "
                         "and keep working after you close this window.", seed=51)
        self.cards = {}
        for key, title, desc in self.FEATURES:
            self.cards[key] = self.sc.add(ToggleCard(self.sc, title, desc, on_toggle=lambda v, k=key: self._set(k, v)),
                                          bottom=10)
        self.sc.add_text("QUICK ACTIONS", top=14)
        self.sc.add(CButtons(self.sc, [
            Pill("▶  Launch Fortnite", self._launch, "primary", 40),
            Pill("Free standby RAM", lambda: self._action("purge_standby", "Standby memory released"), h=40),
            Pill("Flush DNS", lambda: self._action("flush_dns", "DNS cache flushed"), h=40)]))

    def _set(self, key, v):
        tg = self.cards[key].tg
        if not self.app.engine_online:
            self.app.toast("Still starting up, try again in a second.", "err")
            return
        tg.set(v)
        self._pending = time.time()

        def done(res):
            if not (res and res.get("ok")):
                tg.set(not v)
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
            else:
                self.app.toast(("Enabled: " if v else "Disabled: ") +
                               dict((k, t) for k, t, _ in self.FEATURES).get(key, key), "ok" if v else "info")
        self.app.link.call_async("live_set", done, key=key, value=v)

    def _action(self, name, msg):
        self.app.link.call_async("action", lambda r: self.app.toast(msg if r and r.get("ok") else "Action failed.",
                                                                    "ok" if r and r.get("ok") else "err"), name=name)

    def _launch(self):
        try:
            os.startfile("com.epicgames.launcher://apps/fn%3A4fe75bbc5a674f4f9b356b5c90567da5%3AFortnite"
                         "?action=launch&silent=true")
            self.app.toast("Launching Fortnite through the Epic Games Launcher…", "info")
        except OSError:
            self.app.toast("Epic Games Launcher not found.", "err")

    def on_status(self, st):
        if not st or time.time() - getattr(self, "_pending", 0) < 1.5:
            return
        live, li = st.get("live", {}), st.get("live_info", {})
        for k in LIVE_KEYS:
            tg = self.cards[k].tg
            if tg.on != bool(live.get(k)):
                tg.set(bool(live.get(k)))
        c = self.cards
        c["timer"].set_info(f"current {li.get('timer_ms', 0):.2f} ms")
        fn = li.get("fortnite")
        c["fn_boost"].set_info("Fortnite running" if fn else "Fortnite not running", OK if fn else DIM)
        c["bg_deprio"].set_info(f"{li.get('deprio', 0)} apps lowered" if fn else "")
        c["standby"].set_info(f"{li.get('purges', 0)} purges this session")
        c["bg_close"].set_info(f"{li.get('closed', 0)} apps closed" if fn else "")


# ---------------------------------------------------------------------------------------------- details / search
def show_details(app, tw):
    """Everything about one tweak: level, benefit, drawbacks, requirements, exact before -> after, live status."""
    top = ctk.CTkToplevel(app.root, fg_color=BG)
    top.withdraw()
    top.title(tw["title"])
    top.transient(app.root)
    W, H = 760, 640
    top.geometry(f"{W}x{H}")
    tb = rich_text(top, app, height=520, bg=BG)
    tb.pack(fill="both", expand=True, padx=16, pady=(16, 8))
    bar = ctk.CTkFrame(top, fg_color="transparent")
    bar.pack(fill="x", padx=16, pady=(0, 14))
    button(bar, "Close", top.destroy, "ghost").pack(side="right")
    tid = tw["id"]
    if (tid not in app.applied or tw.get("oneshot")) and compat(tw)[0]:
        def sel():
            app.set_selected(tid, True)
            app.toast(f"Selected: {tw['title']}", "ok")
        button(bar, "Select for apply", sel, "primary").pack(side="right", padx=(0, 8))
    text_put(tb, [("Loading…", "dim")])
    top.update_idletasks()
    x = app.root.winfo_rootx() + (app.root.winfo_width() - top.winfo_width()) // 2
    y = app.root.winfo_rooty() + (app.root.winfo_height() - top.winfo_height()) // 2
    top.geometry(f"+{max(0, x)}+{max(0, y)}")
    top.deiconify()
    dark_titlebar(top, BG)
    set_window_icon(top)
    _safe(lambda: top.attributes("-alpha", 0.0))
    app.ticker.animate(("dlg", id(top)), 0.22, lambda e: _safe(lambda: top.attributes("-alpha", e)))
    top.bind("<Escape>", lambda e: top.destroy())

    def work():
        return change_rows(tw), (verify_tweak(tw) if tid in app.applied else None)

    def done(res):
        if not top.winfo_exists():
            return
        if isinstance(res, Exception):
            text_put(tb, [(f"Could not read details: {res}", "bad")])
            return
        rows, status = res
        lvl = tw.get("level", "safe")
        ok, reason, soft = compat(tw)
        P = [(tw["title"] + "\n", "h"), (LEVEL_TEXT[lvl] + "\n", {"safe": "ok", "advanced": "warn",
                                                                  "experimental": "bad"}[lvl])]
        P += [("\nWHAT IT DOES\n", "sec"), (tw["desc"] + "\n", "v")]
        if tw.get("note"):
            P += [("\nHONEST NOTE\n", "sec"), (tw["note"] + "\n", "warn")]
        P += [("\nEXPECTED BENEFIT\n", "sec"),
              ((tw.get("benefit") or ("Not reliably measurable - test it with Benchmark." if lvl == "experimental"
                                       else "As described above.")) + "\n", "v")]
        P += [("\nDRAWBACKS\n", "sec"), ((tw.get("warn") or "None known.") + "\n", "warn" if tw.get("warn") else "v")]
        P += [("\nREQUIREMENTS\n", "sec"),
              ("Administrator: ", "k"), (("yes" if needs_admin(tw) else "no") + "\n", "v"),
              ("Restart needed: ", "k"), (("yes" if tw.get("reboot") and not tw.get("oneshot") else "no") + "\n", "v"),
              ("This PC: ", "k"), (("supported" if ok else "NOT supported - " + reason) + "\n", "ok" if ok else "bad")]
        for s in soft:
            P.append(("⚠ " + s + "\n", "warn"))
        P += [("\nWHAT CHANGES  (current value → new value)\n", "sec")]
        for what, cur, new in rows:
            P.append(("• " + what + "\n", "mono"))
            if cur or new:
                P.append(("    " + (cur or "") + ("  →  " + new if new else "") + "\n", "v"))
        P += [("\nUNDO\n", "sec"),
              (("One-time action: nothing stays changed, so there is nothing to undo." if tw.get("oneshot") else
                "The original values are saved before anything changes. Revert any time from Restore.") + "\n", "v")]
        P += [("\nVERIFICATION\n", "sec")]
        if status:
            st, lines = status
            P.append(({"active": "Active - every checkable value matches.", "partial": "Partially active - some "
                       "values were changed back (by Windows, an update or another program).",
                       "inactive": "Not active - the values no longer match. Revert and re-apply it.",
                       "unchecked": "Cannot be checked automatically."}[st] + "\n",
                      {"active": "ok", "partial": "warn", "inactive": "bad", "unchecked": "dim"}[st]))
            for l in lines[:40]:
                P.append(("  " + l + "\n", "mono"))
        else:
            P.append(("Not applied yet. After applying, this re-reads the live settings to confirm them.\n", "dim"))
        text_put(tb, P)
    app.bg(work, done)


class SearchPage(Page):
    LEVELS = {"All": "all", "Safe": "safe", "Advanced": "advanced", "Experimental": "experimental"}

    def __init__(self, master, app):
        super().__init__(master, app, "Search", "Find any tweak by name, description, registry key or service.",
                         seed=61)
        self.query, self.level = "", "all"
        self.count = self.head_label()
        self.add_head(CSeg(self.sc, list(self.LEVELS), "All", self._lvl, h=34))
        self.add_head(CButtons(self.sc, [Pill("Select shown", self._select_shown, h=34)]))
        self.cards, self.ids = [], []
        self._job = None

    def set_query(self, q):
        self.query = q.strip()
        self._schedule()

    def _lvl(self, v):
        self.level = self.LEVELS.get(v, "all")
        self._schedule()

    def _schedule(self):
        if self._job:
            self.after_cancel(self._job)
        self._job = self.after(180, self._rebuild)

    def _match(self, tw):
        q = self.query.lower()
        if self.level != "all" and tw.get("level") != self.level:
            return False
        if not q:
            return True
        hay = [tw["title"], tw["desc"], tw.get("warn") or "", CATS.get(tw["cat"], ("",))[0], tw.get("level", "")]
        for op in tw["ops"]:
            if op[0] == "reg":
                hay += [op[2], op[3]]
            elif op[0] == "svc":
                hay.append(op[1])
        return all(w in " ".join(hay).lower() for w in q.split())

    def _rebuild(self):
        self._job = None
        for c in self.cards:
            self.app.unregister_card(c.tw["id"], c)
        self.sc.clear()
        self.cards, self.ids = [], []
        hits = [t for t in ORDER if TWEAKS[t]["cat"] != "tools" and self._match(TWEAKS[t])]
        for tid in hits[:60]:
            card = self.sc.add(TweakCard(self.sc, TWEAKS[tid]), bottom=10)
            self.app.register_card(tid, card)
            self.cards.append(card)
            self.ids.append(tid)
        if not hits:
            self.sc.add_text("No tweak matches that search.", font=self.app.c_body, fill=MUTED)
        self.count.set(f"{len(hits)} result{'s' if len(hits) != 1 else ''}" +
                       (f" for “{self.query}”" if self.query else ""))
        self.sc.relayout()
        self.sc.to_top()
        self.sc.intro(stagger=0.02, dist=18, dur=0.4)

    def _select_shown(self):
        n = 0
        for tid in self.ids:
            if compat(TWEAKS[tid])[0] and tid not in self.app.selected:
                self.app.set_selected(tid, True)
                n += 1
        self.app.toast(f"{n} tweak(s) selected", "ok")

    def on_show(self):
        if not self.cards:
            self._rebuild()


# ---------------------------------------------------------------------------------------------- system tools
class SystemPage(Page):
    """Tabs sit on the galaxy header; each tab's content is a fixed panel (its tables and text boxes scroll
    themselves), so nothing big ever moves while you scroll."""
    TABS = (("analysis", "Analysis"), ("procs", "Processes"), ("services", "Services"), ("bench", "Benchmark"),
            ("repair", "Repair"), ("history", "History"))
    TOP = 182

    def __init__(self, master, app):
        super().__init__(master, app, "System Tools",
                         "Deep analysis, process / service managers, real benchmarks, Windows repair tools and the "
                         "history of every change.", seed=71, stars=70)
        self.names = {n: k for k, n in self.TABS}
        self.seg = self.sc.add_float(CSeg(self.sc, [n for _, n in self.TABS], "Analysis",
                                          lambda v: self.show_tab(self.names[v]), h=38))
        self.sc.on_layout.append(lambda W, H: (self.seg.size(0), self.seg.moveto(self.sc.padl, px(128))))
        self.tabs, self.cur = {}, None
        self.tabs["repair"] = RepairTab(self.cv, app)
        self.job = self.tabs["repair"].job
        self.show_tab("analysis")

    def show_tab(self, key):
        if key == self.cur:
            return
        if key not in self.tabs:
            self.tabs[key] = {"analysis": AnalysisTab, "procs": ProcessesTab, "services": ServicesTab,
                              "bench": BenchmarkTab, "history": HistoryTab}[key](self.cv, self.app)
        if self.cur:
            self.tabs[self.cur].place_forget()
        t = self.tabs[key]
        t.tk.call("place", t._w, "-x", px(36), "-y", px(self.TOP), "-relwidth", 1.0, "-width", -px(66),
                  "-relheight", 1.0, "-height", -px(self.TOP + 18))
        self.cur = key
        if self.seg.value != dict(self.TABS)[key]:
            self.seg.set(dict(self.TABS)[key])
        self.tabs[key].on_show()

    def frame(self, now, dt):
        super().frame(now, dt)
        if self.cur == "repair":
            self.tabs["repair"].sc.fx.frame(now, dt)

    def on_show(self):
        if self.cur:
            self.tabs[self.cur].on_show()

    def on_status(self, st):
        for tab in self.tabs.values():
            if hasattr(tab, "on_status"):
                tab.on_status(st)


class _Tab(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG, corner_radius=0)
        self.app = app

    def toolbar(self):
        f = ctk.CTkFrame(self, fg_color="transparent")
        f.pack(fill="x", pady=(0, 12))
        return f

    def on_show(self):
        pass


class AnalysisTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        self.run_btn = button(tb, "⌕  Run deep analysis", self.run, "primary", height=38)
        self.run_btn.pack(side="left")
        self.status = label(tb, "Reads hardware, drivers, disks, network, memory and processes. Changes nothing.",
                            app.f_small, MUTED)
        self.status.pack(side="left", padx=14)
        self.tb = rich_text(self, app, height=600)
        self.tb.pack(fill="both", expand=True)
        self.data = None
        self._btns = []

    def on_show(self):
        if self.data is None and not getattr(self, "_running", False):
            self.run()

    def run(self):
        self._running = True
        self.run_btn.configure(state="disabled")
        self.status.configure(text="Analyzing… (about 5-15 seconds)", text_color=ACCENT_H)
        text_put(self.tb, [("Scanning this PC…\n", "dim")])
        self.app.bg(run_analysis, self._done)

    def _done(self, data):
        self._running = False
        self.run_btn.configure(state="normal")
        if isinstance(data, Exception):
            self.status.configure(text=f"Analysis failed: {data}", text_color=BAD)
            return
        self.data = data
        self.status.configure(text=time.strftime("Last run %H:%M:%S") +
                              (f"  ·  {data['err']}" if data.get("err") else ""), text_color=MUTED)
        self.app.on_hw_ready()
        self.render()

    def render(self):
        d, app = self.data, self.app
        t = self.tb._textbox
        deep, fast = d["deep"] or {}, hw_fast()
        for b in self._btns:
            _safe(b.destroy)
        self._btns = []
        self.tb.configure(state="normal")
        t.delete("1.0", "end")

        def kv(k, v):
            t.insert("end", f"{k:<24}", "k")
            t.insert("end", f"{v}\n", "v")

        def sec(s):
            t.insert("end", s.upper() + "\n", "sec")
        sec("Findings")
        icon = {"bad": "✖", "warn": "⚠", "info": "ℹ", "ok": "✔"}
        for f in build_findings(d, app.applied):
            t.insert("end", f" {icon[f['sev']]}  ", f["sev"] if f["sev"] != "info" else "info")
            t.insert("end", f["title"], "b")
            fix = f.get("fix")
            ftw = get_tweak(fix) if fix else None
            if ftw and compat(ftw)[0] and (fix not in app.applied or ftw.get("oneshot")):
                t.insert("end", "   ")
                b = button(t, "Select fix" if fix not in app.selected else "Selected ✔",
                           lambda x=fix: self._fix(x), "ghost", bg=INSET, height=26, font=app.f_small)
                t.window_create("end", window=b)
                self._btns.append(b)
            t.insert("end", "\n")
            if f["detail"]:
                t.insert("end", "      " + f["detail"] + "\n", "dim")
        cpu = deep.get("cpu") or {}
        sec("\nSystem")
        kv("Processor", f"{cpu.get('name') or fast['cpu']}")
        kv("Cores / threads", f"{cpu.get('cores', '?')} / {cpu.get('threads', '?')}  ·  max "
                              f"{cpu.get('mhz', '?')} MHz  ·  "
                              f"{ {0: 'x86', 9: 'x64', 12: 'ARM64'}.get(cpu.get('arch'), cpu.get('arch'))}")
        board, bios = deep.get("board") or {}, deep.get("bios") or {}
        kv("Motherboard", f"{board.get('maker', '?')} {board.get('model', '')}".strip())
        kv("BIOS", f"{bios.get('ver', '?')} ({bios.get('date', '?')})")
        osd = deep.get("os") or {}
        kv("Windows", f"{osd.get('caption', '?')}  ·  build {osd.get('build', fast['build'])}  ·  "
                      f"{osd.get('arch', '')}")
        kv("Device type", "Laptop / portable" if hw_is_laptop() else "Desktop")
        kv("Power plan", (deep.get("plan") or "").split(":")[-1].strip() or "?")
        kv("Virtualization", f"firmware {'on' if cpu.get('virt') else 'off/unknown'}  ·  hypervisor "
                             f"{'running' if (deep.get('cs') or {}).get('hyperv') else 'not running'}  ·  VBS "
                             f"{ {'0': 'off', '1': 'enabled, not running', '2': 'running'}.get(str(deep.get('vbs')), '?')}")
        sec("\nCPU")
        kv("Busiest processes", ", ".join(f"{p['name']} {p['cpu']:.1f}%" for p in d["top_cpu"][:5]) or "-")
        kv("Processes", f"{d['n_proc']}  ({sum(1 for p in d['procs'] if p['name'].lower() == 'svchost.exe')} "
                        f"svchost.exe)")
        sec("\nMemory")
        m = d["mem"]
        kv("In use", f"{fmt_bytes(m['used'])} of {fmt_bytes(m['total'])} ({m['pct']}%)")
        if m.get("standby") is not None:
            kv("Standby cache / free", f"{fmt_bytes(m['standby'])} / {fmt_bytes(m['free'])}")
        kv("Commit", f"{fmt_bytes(m['commit'])} of {fmt_bytes(m['limit'])} ({m['commit_pct']}%)")
        mods = _as_list(deep.get("ram"))
        if mods:
            kv("Modules", ", ".join(f"{fmt_bytes(int(x.get('size') or 0))} @ {x.get('speed') or x.get('rated') or '?'}"
                                    f" MT/s" for x in mods))
        kv("Biggest users", ", ".join(f"{p['name']} {fmt_bytes(p['priv'])}" for p in d["top_ram"][:6]))
        sec("\nGPU")
        for g in _as_list(deep.get("gpus")):
            kv(str(g.get("name"))[:24], f"driver {g.get('driver', '?')} ({g.get('date', '?')})  ·  "
                                        f"{g.get('w') or '?'}x{g.get('h') or '?'} @ {g.get('hz') or '?'} Hz")
        if d.get("gpu3d") is not None:
            kv("3D load right now", f"{d['gpu3d']:.1f} %")
        sec("\nStorage")
        dk = hw_disks()
        for disk in _as_list(deep.get("disks")):
            kv(str(disk.get("name"))[:24], f"{disk.get('media')}  ·  {disk.get('bus')}  ·  "
                                           f"{fmt_bytes(int(disk.get('size') or 0))}  ·  health {disk.get('health')}")
        for v in _as_list(deep.get("vols")):
            if v.get("size"):
                kv(f"Drive {v.get('letter')}:", f"{fmt_bytes(int(v.get('free') or 0))} free of "
                                                f"{fmt_bytes(int(v['size']))}  ·  {v.get('fs')}")
        te = hw_trim_enabled()
        kv("TRIM", "enabled" if te else "disabled" if te is False else "unknown")
        if dk:
            kv("Windows drive", dk[0])
        sec("\nNetwork")
        for n in _as_list(deep.get("nics")):
            kv(str(n.get("name"))[:24], f"{n.get('status')}  ·  {n.get('speed') or ''}  ·  {n.get('desc')}")
        for x in _as_list(deep.get("dns")):
            kv("DNS " + str(x.get("alias"))[:20], ", ".join(_as_list(x.get("servers"))))
        kv("Gateway", ", ".join(_as_list(deep.get("gw"))) or "-")
        sec("\nSecurity (reported, never changed)")
        av = deep.get("av") or {}
        kv("Defender real-time", {True: "on", False: "OFF"}.get(av.get("rt"), "unknown / other antivirus"))
        kv("Firewall", ", ".join(f"{x.get('n')} {'on' if x.get('on') else 'OFF'}" for x in _as_list(deep.get("fw")))
           or "unknown")
        self.tb.configure(state="disabled")

    def _fix(self, tid):
        self.app.set_selected(tid, True)
        self.app.toast(f"Selected: {get_tweak(tid)['title']} - review it on Apply.", "ok")
        self.render()


class ProcessesTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        button(tb, "↻  Refresh", self.refresh, "ghost", height=36).pack(side="left")
        self.group = switch(tb, app, True, lambda: self.render(), text="  Group by name", bg=BG)
        self.group.pack(side="left", padx=(16, 0))
        button(tb, "End process", self._end, "danger", height=36).pack(side="right")
        self.summary = label(tb, "", app.f_small, MUTED)
        self.summary.pack(side="right", padx=14)
        self.table = DataTable(self, app, [("name", "Process", 3.0), ("count", "Count", 0.8), ("cpu", "CPU", 0.9),
                                           ("ws", "Memory", 1.3), ("priv", "Private", 1.3), ("pid", "PID", 0.9)],
                               height=520)
        self.table.sort_col, self.table.sort_rev = "priv", True
        self.table.empty_text = "Measuring processes…"
        self.table.pack(fill="both", expand=True)
        label(self, "CPU is measured over 1 second. Private = memory only this process uses. Windows core, security "
                    "and anti-cheat processes cannot be ended from here.", app.f_small, DIM).pack(fill="x", pady=(8, 0))
        self.rows, self._busy = [], False

    def on_show(self):
        self.refresh()
        self._auto()

    def _auto(self):
        if getattr(self, "_auto_job", None):
            self.after_cancel(self._auto_job)
        self._auto_job = self.after(5000, self._auto_tick)

    def _auto_tick(self):
        if self.winfo_ismapped() and self.app.root.state() not in ("withdrawn", "iconic"):
            self.refresh()
        self._auto()

    def refresh(self):
        if self._busy:
            return
        self._busy = True
        self.app.bg(lambda: process_usage(1.0), self._done)

    def _done(self, rows):
        self._busy = False
        if not isinstance(rows, Exception):
            self.rows = rows
            self.render()

    def render(self):
        rows = self.rows
        self.summary.configure(text=f"{len(rows)} processes  ·  {fmt_bytes(sum(r['ws'] for r in rows))} working "
                                    f"set  ·  CPU {sum(r['cpu'] for r in rows):.0f}%")
        if self.group.get():
            agg = {}
            for r in rows:
                a = agg.setdefault(r["name"], {"name": r["name"], "count": 0, "cpu": 0.0, "ws": 0, "priv": 0,
                                                 "pid": r["pid"]})
                a["count"] += 1
                a["cpu"] += r["cpu"]
                a["ws"] += r["ws"]
                a["priv"] += r["priv"]
            data = list(agg.values())
        else:
            data = [{**r, "count": 1} for r in rows]
        out = []
        for a in data:
            pid = a["pid"] if a["count"] == 1 else "-"
            out.append({"id": a["name"] if self.group.get() else a["pid"],
                        "vals": [a["name"], a["count"], f"{a['cpu']:.1f} %", fmt_bytes(a["ws"]), fmt_bytes(a["priv"]),
                                 pid],
                        "sort": [a["name"], a["count"], a["cpu"], a["ws"], a["priv"], a["pid"]],
                        "tag": "dim" if a["name"].lower() in PROTECTED_PROCS else None})
        self.table.set_rows(out)

    def _end(self):
        r = self.table.selected()
        if not r:
            self.app.toast("Select a process first.", "warn")
            return
        name, cnt, pid = r["vals"][0], r["vals"][1], str(r["vals"][5])
        if name.lower() in PROTECTED_PROCS or name.lower() == FN_EXE.lower() or str(os.getpid()) == pid:
            self.app.toast(f"{name} is protected (Windows core, security, anti-cheat or the game).", "err")
            return
        what = f"all {cnt} '{name}' processes" if pid == "-" else f"'{name}' (PID {pid})"
        if not ask(self.app, "End process?", f"End {what}? Unsaved work in that program is lost.", "End process",
                   danger=True):
            return
        cmd = ["taskkill", "/F", "/IM", name] if pid == "-" else ["taskkill", "/F", "/PID", str(int(pid))]

        def done(res):
            rc, out = res if not isinstance(res, Exception) else (-1, str(res))
            self.app.toast(f"Ended {name}." if rc == 0 else f"Could not end {name}: {out.strip()[:120]}",
                           "ok" if rc == 0 else "err")
            self.refresh()
        self.app.bg(lambda: run(cmd, timeout=30), done)


class ServicesTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        self.q = ctk.CTkEntry(tb, placeholder_text="Filter services…", width=240, height=36, corner_radius=18,
                              fg_color="#150d2a", border_color=BORDER, border_width=1, text_color=TEXT,
                              placeholder_text_color=DIM, font=app.f_body, bg_color=BG)
        self.q.pack(side="left")
        self.q.bind("<KeyRelease>", lambda e: self._filter_soon())
        self.running = switch(tb, app, False, lambda: self.render(), text="  Running only", bg=BG)
        self.running.pack(side="left", padx=(16, 0))
        button(tb, "↻  Refresh", self.refresh, "ghost", height=36).pack(side="left", padx=12)
        button(tb, "Open Windows Services", lambda: _safe(lambda: os.startfile("services.msc")), "ghost",
               height=36).pack(side="right")
        self.table = DataTable(self, app, [("name", "Service", 1.6), ("display", "Display name", 3.0),
                                           ("start", "Startup", 1.1), ("state", "Status", 0.9),
                                           ("kind", "Safety", 1.2)], height=480, on_select=lambda r: self._sel())
        self.table.empty_text = "Loading services…"
        self.table.pack(fill="both", expand=True)
        bb = ctk.CTkFrame(self, fg_color="transparent")
        bb.pack(fill="x", pady=(10, 0))
        self.info = label(bb, "", app.f_small, MUTED, wrap=560)
        self.info.pack(side="left", fill="x", expand=True)
        self.b_dis = button(bb, "Disable", lambda: self._set(4), "danger", height=36)
        self.b_dis.pack(side="right")
        self.b_man = button(bb, "Set to Manual", lambda: self._set(3), "ghost", height=36)
        self.b_man.pack(side="right", padx=(0, 8))
        self.catalog = {}
        for tid in ORDER:
            for op in TWEAKS[tid]["ops"]:
                if op[0] == "svc":
                    self.catalog.setdefault(op[1].lower(), TWEAKS[tid]["title"])
        self.rows = []
        self._fjob = None
        self._sel()

    def _filter_soon(self):
        if self._fjob:
            self.after_cancel(self._fjob)
        self._fjob = self.after(150, self.render)

    def on_show(self):
        if not self.rows:
            self.refresh()

    def on_status(self, st):
        job = (st or {}).get("job")
        if job and job.get("state") == "done" and job.get("id") != getattr(self, "_seen_job", None):
            self._seen_job = job.get("id")
            if self.rows:
                self.refresh()

    def refresh(self):
        self.app.bg(list_services, self._done)

    def _done(self, rows):
        if isinstance(rows, Exception):
            self.info.configure(text=f"Could not list services: {rows}", text_color=BAD)
            return
        self.rows = rows
        self.render()

    def _kind(self, r):
        if svc_protected(r["name"]):
            return "Protected"
        if r["name"].lower() in self.catalog:
            return "In a tweak"
        return "Other (advanced)"

    def render(self):
        self._fjob = None
        q = self.q.get().strip().lower()
        applied = " ".join(self.app.applied)
        out = []
        for r in self.rows:
            if self.running.get() and r["state"] != "Running":
                continue
            if q and q not in r["name"].lower() and q not in r["display"].lower():
                continue
            k = self._kind(r)
            start = SVC_START_TXT.get(r["start"], "?") + (" (delayed)" if r["delayed"] and r["start"] == 2 else "")
            out.append({"id": r["name"], "vals": [r["name"], r["display"], start, r["state"], k],
                        "tag": "dim" if k == "Protected" else "ok" if f"svc|{r['name']}|" in applied else None})
        out.sort(key=lambda x: x["vals"][1].lower())
        self.table.set_rows(out)
        self._sel()

    def _sel(self):
        r0 = self.table.selected()
        if not r0:
            self.info.configure(text="Select a service. Protected services (Windows core, networking, audio, security, "
                                     "updates, anti-cheat) can't be changed here.", text_color=MUTED)
            self.b_man.configure(state="disabled")
            self.b_dis.configure(state="disabled")
            return
        r = next((x for x in self.rows if x["name"] == r0["id"]), None)
        if not r:
            return
        k = self._kind(r)
        txt = f"{r['display']}  ·  {k}"
        if r["name"].lower() in self.catalog:
            txt += f"  ·  part of tweak: {self.catalog[r['name'].lower()]}"
        self.info.configure(text=txt, text_color=BAD if k == "Protected" else TEXT)
        can = k != "Protected"
        self.b_man.configure(state="normal" if can and (r["start"] or 0) < 3 else "disabled")
        self.b_dis.configure(state="normal" if can and (r["start"] or 0) < 4 else "disabled")

    def _set(self, target):
        r0 = self.table.selected()
        if not r0:
            return
        name = r0["id"]
        tid = f"svc|{name}|{target}"
        if not make_svc_tweak(tid):
            self.app.toast("This service can't be changed.", "err")
            return
        r = next((x for x in self.rows if x["name"] == name), {})
        msg = (f"Set '{r.get('display', name)}' to {SVC_START_TXT[target]}? The current startup type is saved and you "
               f"can undo it from Restore.")
        if self._kind(r).startswith("Other"):
            msg += ("\n\nADVANCED: this service isn't in the curated list. Only continue if you know what it does - "
                    "some programs or devices may stop working until you revert it.")
        if not ask(self.app, "Change service?", msg, "Change it", danger=target == 4):
            return

        def done(res):
            if res and res.get("ok"):
                self.app.toast(f"Changing {name}…", "info")
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("apply", done, ids=[tid], restore_point=False)


class BenchmarkTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        label(tb, "Duration", app.f_small, MUTED).pack(side="left", padx=(0, 8))
        self.durseg = ctk.CTkSegmentedButton(tb, values=["15 s", "30 s", "60 s"], height=36, corner_radius=18,
                                             fg_color="#1a1130", selected_color=VIOLET, selected_hover_color="#a463ff",
                                             unselected_color="#1a1130", unselected_hover_color="#2b1a4f",
                                             text_color=TEXT, font=app.f_small, bg_color=BG)
        self.durseg.set("30 s")
        self.durseg.pack(side="left")
        self.run_btn = button(tb, "▶  Run benchmark", self.run, "primary", height=38)
        self.run_btn.pack(side="left", padx=(12, 0))
        self.prog = label(tb, "", app.f_small, ACCENT_H)
        self.prog.pack(side="left", padx=12)
        label(self, "Leave the PC idle while it runs (close games and downloads). Everything shown is measured on this "
                    "PC - nothing is estimated. Frame times need a capture tool such as PresentMon, so they are not "
                    "measured here. Run once before and once after applying (and restarting) to compare.",
              app.f_small, DIM, wrap=860).pack(fill="x", pady=(0, 10))
        self.table = DataTable(self, app, [("when", "When", 1.4), ("label", "Label", 1.8), ("applied", "Tweaks", 0.7),
                                           ("procs", "Processes", 0.9), ("cpu", "CPU", 0.8), ("dpc", "DPC", 0.8),
                                           ("ram", "RAM", 1.0), ("ping", "Ping", 1.3)], height=230,
                               on_select=lambda r: self.compare())
        self.table.empty_text = "No runs yet."
        self.table.pack(fill="x")
        bb = ctk.CTkFrame(self, fg_color="transparent")
        bb.pack(fill="x", pady=10)
        button(bb, "★  Set as baseline", self._baseline, "ghost", height=34).pack(side="left")
        button(bb, "Delete run", self._delete, "ghost", height=34).pack(side="left", padx=8)
        self.tb = rich_text(self, app, height=340)
        self.tb.pack(fill="both", expand=True)
        self.data = load_json(BENCH_FILE, {"runs": [], "baseline": None})
        self.render()

    def run(self):
        self.run_btn.configure(state="disabled")
        self.prog.configure(text="Measuring… 0%", text_color=ACCENT_H)

        def progress(f):
            self.app.link.q.put(("cb", lambda v: self.prog.configure(text=f"Measuring… {int(v * 100)}%"), f))
        dur = int(self.durseg.get().split()[0])
        self._dur = dur
        self.app.bg(lambda: run_benchmark(dur, progress), self._done)

    def _done(self, res):
        self.run_btn.configure(state="normal")
        if isinstance(res, Exception):
            self.prog.configure(text=f"Benchmark failed: {res}", text_color=BAD)
            return
        self.prog.configure(text="Done.", text_color=OK)
        n = len(self.app.applied)
        runs = self.data.setdefault("runs", [])
        rid = int(time.time())
        runs.append({"id": rid, "ts": time.time(), "label": f"Run {len(runs) + 1}" + (" (before tweaks)" if not n
                                                                                       else f" ({n} tweaks)"),
                     "applied": n, "duration": self._dur, "m": res})
        if not self.data.get("baseline"):
            self.data["baseline"] = rid
        save_json(BENCH_FILE, self.data)
        self.render(select=rid)

    def render(self, select=None):
        base = self.data.get("baseline")
        out = []
        for r in self.data.get("runs", []):
            m = r["m"]
            p = (m.get("ping") or {}).get("Cloudflare") or {}
            out.append({"id": str(r["id"]), "vals": [
                time.strftime("%d %b %H:%M", time.localtime(r["ts"])), r["label"] + ("  ★" if r["id"] == base else ""),
                r["applied"], f"{m['procs']:.0f}" if m.get("procs") is not None else "-",
                f"{m['cpu_avg']:.1f}%" if m.get("cpu_avg") is not None else "-",
                f"{m['dpc']:.2f}%" if m.get("dpc") is not None else "-",
                fmt_bytes(m["ram"]) if m.get("ram") else "-",
                f"{p['avg']:.0f} ms ±{p['jitter']:.0f}" if p.get("avg") is not None else "-"],
                "sort": [r["ts"], r["label"], r["applied"], m.get("procs") or 0, m.get("cpu_avg") or 0,
                         m.get("dpc") or 0, m.get("ram") or 0, p.get("avg") or 0]})
        self.table.set_rows(out)
        if select is not None:
            self.table.select(str(select), notify=False)
        elif out:
            self.table.select(out[-1]["id"], notify=False)
        self.compare()

    def _run(self, rid):
        return next((r for r in self.data.get("runs", []) if str(r["id"]) == str(rid)), None)

    def compare(self):
        sel = self.table.selected()
        cur = self._run(sel["id"]) if sel else None
        base = self._run(self.data.get("baseline"))
        if not cur:
            text_put(self.tb, [("No runs yet. Press 'Run benchmark' to measure this PC.\n", "dim")])
            return
        P = [(f"{cur['label']}", "h"), (f"   measured {cur['duration']} s\n", "dim")]
        if base and base["id"] != cur["id"]:
            P.append((f"compared with baseline: {base['label']}\n\n", "dim"))
        else:
            P.append(("(this is the baseline - run again after applying tweaks to compare)\n\n", "dim"))
        brows = {lbl: v for lbl, v, _, _ in bench_rows(base["m"])} if base and base["id"] != cur["id"] else {}
        for lbl, v, fmt, lower in bench_rows(cur["m"]):
            P.append((f"{lbl:<34}", "k"))
            if v is None:
                P.append(("not available" + (" (needs admin)" if "boot" in lbl else "") + "\n", "dim"))
                continue
            P.append((f"{fmt(v):>14}", "v"))
            b = brows.get(lbl)
            if b is not None:
                diff = v - b
                pct = (diff / b * 100) if b else 0
                better = (diff < 0) if lower else (diff > 0)
                tiny = abs(pct) < 3 or abs(diff) < 1e-9
                P.append((f"   was {fmt(b)}", "dim"))
                P.append((f"   {'+' if diff > 0 else ''}{pct:.0f}%" if b else "", "dim" if tiny else
                          ("ok" if better else "warn")))
            P.append(("\n", "v"))
        P.append(("\nFrame times: not measured (needs PresentMon or CapFrameX while the game runs).\n", "dim"))
        P.append(("Differences under ~3% are within normal run-to-run noise.\n", "dim"))
        text_put(self.tb, P)

    def _baseline(self):
        sel = self.table.selected()
        if sel:
            self.data["baseline"] = int(sel["id"])
            save_json(BENCH_FILE, self.data)
            self.render(select=sel["id"])

    def _delete(self):
        sel = self.table.selected()
        if not sel:
            return
        self.data["runs"] = [r for r in self.data.get("runs", []) if str(r["id"]) != sel["id"]]
        if str(self.data.get("baseline")) == sel["id"]:
            self.data["baseline"] = self.data["runs"][0]["id"] if self.data["runs"] else None
        save_json(BENCH_FILE, self.data)
        self.render()


class RepairTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        self.sc = Scroller(self, app, header=0, padx=(0, 18), sky=False)
        self.sc.pack(fill="both", expand=True)
        for tid in [t for t in ORDER if TWEAKS[t]["cat"] == "tools"]:
            tw = TWEAKS[tid]
            lines = [(tw["desc"], MUTED)] + ([("⚠  " + tw["warn"], WARN)] if tw.get("warn") else [])
            self.sc.add(CRow(self.sc, tw["title"], lines, [Pill("Run", lambda t=tid: self.run(t), h=32)],
                             chips=[tw.get("level", "safe")]), bottom=8)
        self.sc.add(CButtons(self.sc, [Pill(lbl, lambda t=target: self._open(t), h=34) for lbl, target in (
            ("Open System Restore", "rstrui.exe"), ("Windows Security", "windowsdefender:"),
            ("Windows Update", "ms-settings:windowsupdate"), ("Storage settings", "ms-settings:storagesense"))]),
            top=4, bottom=12)
        self.job = self.sc.add(CJob(self.sc, lines=7))

    def _open(self, target):
        try:
            os.startfile(target)
        except OSError as ex:
            self.app.toast(f"Could not open: {ex}", "err")

    def run(self, tid):
        tw = TWEAKS[tid]
        if tw.get("level") == "advanced" and not ask(self.app, tw["title"], f"{tw['desc']}\n\n⚠ "
                                                                            f"{tw.get('warn') or ''}", "Run it",
                                                     danger=True):
            return

        def done(res):
            if res and res.get("ok"):
                self.app.toast(f"Running: {tw['title']}…", "info")
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("apply", done, ids=[tid], restore_point=False)


class HistoryTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        button(tb, "↻  Refresh", self.refresh, "ghost", height=36).pack(side="left")
        button(tb, "Open full log", lambda: self._open(LOG_FILE), "ghost", height=36).pack(side="left", padx=8)
        button(tb, "Export backup…", lambda: export_backup(app), "ghost", height=36).pack(side="left")
        self.table = DataTable(self, app, [("when", "When", 1.4), ("action", "Action", 0.9), ("items", "Items", 3.6),
                                           ("result", "Result", 2.0)], height=270, on_select=lambda r: self._detail())
        self.table.empty_text = "No changes recorded yet."
        self.table.pack(fill="x")
        self.tb = rich_text(self, app, height=320)
        self.tb.pack(fill="both", expand=True, pady=(10, 0))
        self.hist = []

    def _open(self, p):
        try:
            os.startfile(p)
        except OSError:
            self.app.toast("No log file yet.", "warn")

    def on_show(self):
        self.refresh()

    def on_status(self, st):
        job = (st or {}).get("job")
        if job and job.get("state") == "done" and job.get("id") != getattr(self, "_seen", None):
            self._seen = job.get("id")
            if self.winfo_ismapped():
                self.refresh()

    def refresh(self):
        self.hist = list(reversed(load_json(HISTORY_FILE, [])))
        out = []
        for i, h in enumerate(self.hist):
            names = ", ".join(x["title"] for x in h.get("items", []))
            out.append({"id": str(i), "vals": [time.strftime("%d %b %Y %H:%M", time.localtime(h["ts"])),
                                               h["kind"].capitalize(), names[:140],
                                               f"{h.get('ok', 0)} done · {h.get('skipped', 0)} skipped · "
                                               f"{h.get('failed', 0)} failed"],
                        "sort": [h["ts"], h["kind"], names, h.get("ok", 0)],
                        "tag": "warn" if h.get("failed") else None})
        self.table.set_rows(out)
        if out:
            self.table.select("0")
        else:
            text_put(self.tb, [("No changes recorded yet. Every apply / revert / repair run is listed here.\n", "dim")])

    def _detail(self):
        sel = self.table.selected()
        if not sel:
            return
        h = self.hist[int(sel["id"])]
        P = [(f"{h['kind'].capitalize()} - {time.strftime('%d %b %Y %H:%M:%S', time.localtime(h['ts']))}\n", "h")]
        if h.get("restore_point"):
            P.append((f"System Restore point: {h['restore_point']}\n", "dim"))
        if h.get("reboot"):
            P.append(("A restart was required to finish.\n", "warn"))
        for it in h.get("items", []):
            P.append((f"  {it.get('result', '?'):<8}", {"ok": "ok", "skipped": "dim", "failed": "bad"}.get(
                it.get("result"), "v")))
            P.append((f" {it['title']}\n", "v"))
            if it.get("why"):
                P.append((f"            {it['why']}\n", "dim"))
        text_put(self.tb, P)


def export_backup(app):
    path = ctk.filedialog.asksaveasfilename(parent=app.root, title="Export backup", defaultextension=".json",
                                            initialfile=time.strftime("2dev2weeks-backup-%Y%m%d-%H%M.json"),
                                            filetypes=[("JSON", "*.json")])
    if not path:
        return
    data = {"app": APP_NAME, "version": VERSION, "exported": time.strftime("%Y-%m-%d %H:%M:%S"),
            "state": load_json(STATE_FILE, {}), "backups": load_json(BACKUP_FILE, {}),
            "history": load_json(HISTORY_FILE, [])}
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        app.toast("Backup exported: every original value that was saved before a change.", "ok")
    except OSError as ex:
        app.toast(f"Could not export: {ex}", "err")


# ---------------------------------------------------------------------------------------------- sidebar
class Sidebar(ctk.CTkCanvas):
    WIDTH = 236

    def __init__(self, master, app):
        super().__init__(master, width=px(self.WIDTH), bg=SIDEBAR, highlightthickness=0, bd=0)
        self.app = app
        w = self.w = px(self.WIDTH)
        self.items, self.order = {}, []
        self.active = self.hovered = None
        self.pill_y = self.hov_y = None
        self.sky = GalaxyLayer(self, app, stars=22, seed=9, bg=SIDEBAR, kind="side")
        self.edge = self.create_line(w - 1, 0, w - 1, 10, fill=BORDER)
        # logo
        L = px(22)
        for (dx, dy), col in (((0, 3), "#2a0f4f"), ((2, 1), "#1f0b3a")):
            self.create_text(L + px(dx), px(24) + px(dy), text="2DEV", anchor="nw", font=app.c_logo, fill=col)
        t1 = self.create_text(L, px(24), text="2DEV", anchor="nw", font=app.c_logo, fill=TEXT)
        bb = self.bbox(t1)
        bx = bb[2] + px(4)
        self.bolt = draw_bolt(self, bx, px(27), px(15), px(24), ACCENT)
        self.w2 = self.create_text(bx + px(19), px(24), text="2WEEKS", anchor="nw", font=app.c_logo, fill=ACCENT_H)
        self.create_text(L + px(1), px(60), text="P C   T W E A K E R   ·   G A L A X Y", anchor="nw",
                         font=app.c_chip, fill=DIM)
        # search
        self.search = ctk.CTkEntry(self, placeholder_text="⌕  Search tweaks…", height=36, corner_radius=18,
                                   fg_color="#150d2a", border_color=BORDER, border_width=1, text_color=TEXT,
                                   placeholder_text_color=DIM, font=app.f_body, bg_color=SIDEBAR)
        self.create_window(px(16), px(92), window=self.search, anchor="nw", width=w - px(32))
        self.search.bind("<KeyRelease>", self._s_key)
        # nav
        self.hov = round_rect(self, px(10), 0, w - px(12), px(32), px(11), fill="#140b29", outline="", state="hidden")
        self.pill = round_rect(self, px(10), 0, w - px(12), px(32), px(11), fill="#24124a", outline="#4a2a8a",
                               state="hidden")
        self.bar = self.create_line(px(14), 0, px(14), 0, fill=ACCENT, width=px(3), capstyle="round", state="hidden")
        y = px(142)
        for entry in NAV:
            if isinstance(entry, str):
                self.create_text(px(26), y + px(12), text=entry, anchor="w", font=app.c_section, fill=DIM)
                y += px(24)
                continue
            key, lbl, icon = entry
            h = px(32)
            ic = self.create_text(px(30), y + h / 2, text=icon, anchor="w", font=app.c_icon, fill=MUTED)
            tx = self.create_text(px(58), y + h / 2, text=lbl, anchor="w", font=app.c_nav, fill=MUTED)
            self.items[key] = {"y": y, "h": h, "ic": ic, "tx": tx}
            self.order.append(key)
            y += h + px(2)
        self.nav_end = y
        ay = self.items["apply"]
        self.badge = round_rect(self, w - px(52), ay["y"] + px(7), w - px(22), ay["y"] + ay["h"] - px(7), px(9),
                                fill=VIOLET, outline="", state="hidden")
        self.badge_t = self.create_text(w - px(37), ay["y"] + ay["h"] / 2, text="", font=app.c_chip, fill="#ffffff",
                                        state="hidden")
        # status + credits (positioned on resize)
        self.st_ring = self.create_oval(0, 0, 0, 0, outline=SIDEBAR, width=px(2))
        self.st_dot = self.create_oval(0, 0, 0, 0, fill=DIM, outline="")
        self.st_tx = self.create_text(0, 0, text="Starting…", anchor="w", font=app.c_card, fill=TEXT)
        self.st_sub = self.create_text(0, 0, text=f"v{VERSION}", anchor="w", font=app.c_small, fill=DIM)
        self.credit = self.create_text(0, 0, text=f"✦ made by {CREDIT}", anchor="w", font=app.c_small,
                                       fill="#7a6aa8")
        self.fps_t = self.create_text(0, 0, text="", anchor="e", font=app.c_chip, fill=DIM)
        self.dot_col = DIM
        self.bind("<Configure>", self._cfg)
        self.bind("<Motion>", lambda e: self._set_hover(self._key_at(e.y)))
        self.bind("<Leave>", lambda e: self._set_hover(None))
        self.bind("<Button-1>", self._click)
        self.tag_raise("sky")
        self.tag_lower("sky")

    def _cfg(self, e):
        h = e.height
        self.coords(self.edge, self.w - 1, 0, self.w - 1, h)
        L = px(26)
        by = max(self.nav_end + px(40), h - px(62))
        self.coords(self.st_dot, L - px(5), by - px(5), L + px(5), by + px(5))
        self.coords(self.st_tx, L + px(14), by - px(7))
        self.coords(self.st_sub, L + px(14), by + px(11))
        self.coords(self.credit, L - px(4), by + px(38))
        self.coords(self.fps_t, self.w - px(16), by + px(38))
        self.st_xy = (L, by)

    def frame(self, now, dt):
        self.sky.frame(now, dt)
        if not hasattr(self, "_c"):
            self._c = now + 0.016
        if due(self, "_b", now, 30):
            v = 0.5 + 0.5 * math.sin(now * 2.0)
            self.itemconfigure(self.bolt, fill=lerp_color(ACCENT, PINK, v))
            self.itemconfigure(self.w2, fill=lerp_color(ACCENT_H, "#f0abfc", 0.5 + 0.5 * math.sin(now * 1.1)))
        elif due(self, "_c", now, 40):
            self.itemconfigure(self.credit, fill=lerp_color("#6b5f8f", ACCENT_H, 0.5 + 0.5 * math.sin(now * 0.8)))
            if getattr(self, "st_xy", None):
                p = (now % 1.8) / 1.8
                r = px(5 + 9 * p)
                L, by = self.st_xy
                self.coords(self.st_ring, L - r, by - r, L + r, by + r)
                self.itemconfigure(self.st_ring, outline=lerp_color(self.dot_col, SIDEBAR, p))
            if due(self, "_f", now, 2):
                f = self.app.ticker.fps
                self.itemconfigure(self.fps_t, text=f"\u25c6 {f:.0f} FPS",
                                   fill=OK if f >= 58 else WARN if f >= 40 else BAD)

    def _s_key(self, e):
        if e.keysym == "Escape":
            self.search.delete(0, "end")
            self.app.root.focus_set()
            return
        q = self.search.get()
        if q.strip() or self.app.current == "search":
            self.app.search(q)

    def _key_at(self, y):
        for k in self.order:
            it = self.items[k]
            if it["y"] <= y <= it["y"] + it["h"]:
                return k
        return None

    def _click(self, e):
        k = self._key_at(e.y)
        if k:
            self.sky.fx.emit(e.x, e.y, n=12, speed=170, life=0.55, size=2.2, grav=150)
            self.sky.fx.ring(e.x, e.y, 24, ACCENT_H, 0.45)
            self.app.show(k)

    def _bump(self, key, up):
        it = self.items[key]
        y0 = it["y"] + it["h"] / 2
        start, target = it.get("lift", 0.0), 1.0 if up else 0.0

        def step(e):
            it["lift"] = v = start + (target - start) * e
            self.coords(it["ic"], px(30) + px(2) * v, y0 - px(2) * v)
            self.coords(it["tx"], px(58) + px(5) * v, y0)
        self.app.ticker.animate(("bump", key), 0.38, step, ease=ease_out_back)

    def _paint(self, k):
        it = self.items[k]
        on = k == self.active
        hv = k == self.hovered
        self.itemconfigure(it["tx"], fill=TEXT if on or hv else MUTED)
        self.itemconfigure(it["ic"], fill=ACCENT_H if on else (TEXT if hv else MUTED))

    def _set_hover(self, key):
        if key == self.hovered:
            return
        old, self.hovered = self.hovered, key
        if old:
            self._paint(old)
            self._bump(old, False)
        if key:
            self._paint(key)
            self._bump(key, True)
            self.configure(cursor="hand2")
        else:
            self.configure(cursor="")
        if key and key != self.active:
            it = self.items[key]
            ty = it["y"]
            sy = self.hov_y if self.hov_y is not None and self.itemcget(self.hov, "state") != "hidden" else ty
            self.itemconfigure(self.hov, state="normal")

            def step(e):
                self.hov_y = sy + (ty - sy) * e
                self.coords(self.hov, rr_points(px(10), self.hov_y, self.w - px(12), self.hov_y + it["h"], px(11)))
            self.app.ticker.animate("nav_hov", 0.14, step)
        else:
            self.app.ticker.cancel("nav_hov")
            self.itemconfigure(self.hov, state="hidden")

    def set_active(self, key):
        old, self.active = self.active, key
        if old:
            self._paint(old)
        self._paint(key)
        it = self.items[key]
        ty = it["y"]
        sy = self.pill_y if self.pill_y is not None else ty
        self.itemconfigure(self.pill, state="normal")
        self.itemconfigure(self.bar, state="normal")
        if self.hovered == key:
            self.itemconfigure(self.hov, state="hidden")

        def step(e):
            y = sy + (ty - sy) * e
            self.pill_y = y
            self.coords(self.pill, rr_points(px(10), y, self.w - px(12), y + it["h"], px(11)))
            self.coords(self.bar, px(14), y + px(9), px(14), y + it["h"] - px(9))
        self.app.ticker.animate("nav_pill", 0.42, step, ease=ease_out_back)

    def set_active_none(self):
        old, self.active = self.active, None
        if old:
            self._paint(old)
        self.itemconfigure(self.pill, state="hidden")
        self.itemconfigure(self.bar, state="hidden")
        self.pill_y = None

    def set_badge(self, n):
        st = "normal" if n else "hidden"
        self.itemconfigure(self.badge, state=st)
        self.itemconfigure(self.badge_t, state=st, text=str(n) if n < 100 else "99+")
        if n:
            self.app.ticker.animate("badge", 0.5, lambda e: self.itemconfigure(self.badge, fill=lerp_color(
                PINK, VIOLET, e)))

    def set_engine(self, st):
        if st:
            txt = "Running" + (" as admin" if st.get("admin") else " (not admin)")
            sub = f"pid {st['pid']}  ·  v{VERSION}"
            col = OK if st.get("admin") else WARN
        else:
            txt, sub, col = "Not ready", f"v{VERSION}", BAD
        self.dot_col = col
        self.itemconfigure(self.st_dot, fill=col)
        self.itemconfigure(self.st_tx, text=txt)
        self.itemconfigure(self.st_sub, text=sub)


# ---------------------------------------------------------------------------------------------- license keys
# One-time keys: the Vercel key server lets the first PC that uses a key claim it and signs the answer with its
# private Ed25519 key. The app only accepts answers signed by that key, bound to this PC's ID - so a fake server,
# an edited license file or a license copied to another PC doesn't unlock anything.
_EP = 2 ** 255 - 19
_EQ = 2 ** 252 + 27742317777372353535851937790883648493
_ED = -121665 * pow(121666, _EP - 2, _EP) % _EP
_ESQ = pow(2, (_EP - 1) // 4, _EP)


def _ed_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % _EP
    B = (a[1] + a[0]) * (b[1] + b[0]) % _EP
    C = 2 * a[3] * b[3] * _ED % _EP
    D = 2 * a[2] * b[2] % _EP
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _EP, G * H % _EP, F * G % _EP, E * H % _EP)


def _ed_mul(s, pt):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _ed_add(q, pt)
        pt = _ed_add(pt, pt)
        s >>= 1
    return q


def _ed_point(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= _EP:
        return None
    x2 = (y * y - 1) * pow(_ED * y * y + 1, _EP - 2, _EP) % _EP
    x = pow(x2, (_EP + 3) // 8, _EP)
    if (x * x - x2) % _EP:
        x = x * _ESQ % _EP
    if (x * x - x2) % _EP:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = _EP - x
    return (x, y, 1, x * y % _EP)


_EGY = 4 * pow(5, _EP - 2, _EP) % _EP
_EG = _ed_point(_EGY.to_bytes(32, "little"))


def ed25519_verify(pub, msg, sig):
    """RFC 8032 Ed25519 signature check (stdlib only)."""
    try:
        if len(sig) != 64:
            return False
        A, R = _ed_point(pub), _ed_point(sig[:32])
        if not A or not R:
            return False
        s = int.from_bytes(sig[32:], "little")
        if s >= _EQ:
            return False
        h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _EQ
        P1, P2 = _ed_mul(s, _EG), _ed_add(R, _ed_mul(h, A))
        return (P1[0] * P2[2] - P2[0] * P1[2]) % _EP == 0 and (P1[1] * P2[2] - P2[1] * P1[2]) % _EP == 0
    except Exception:
        return False


_MID = None


def machine_id():
    """Stable ID for this PC (hash of the Windows install ID + system drive serial - nothing personal leaves it)."""
    global _MID
    if _MID:
        return _MID
    parts = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            parts.append(str(winreg.QueryValueEx(k, "MachineGuid")[0]))
    except Exception:
        pass
    try:
        ser = wintypes.DWORD()
        drive = (os.environ.get("SystemDrive") or "C:") + "\\"
        if ctypes.windll.kernel32.GetVolumeInformationW(drive, None, 0, ctypes.byref(ser), None, None, None, 0):
            parts.append(str(ser.value))
    except Exception:
        pass
    if not parts:
        parts.append(socket.gethostname())
    _MID = hashlib.sha256(("2d2w-hw|" + "|".join(parts)).encode()).hexdigest()[:40]
    return _MID


def _license_check(payload, sig_b64, key=None):
    """The decoded license if the signature is ours and it belongs to this PC (and key, if given)."""
    try:
        pub = bytes.fromhex(LICENSE_PUBKEY)
        if not ed25519_verify(pub, payload.encode("utf-8"), base64.b64decode(sig_b64)):
            return None
        lic = json.loads(payload)
        if lic.get("h") != machine_id() or (key and lic.get("k") != key):
            return None
        return lic
    except Exception:
        return None


def license_load():
    try:
        with open(LICENSE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        return _license_check(d["payload"], d["sig"])
    except Exception:
        return None


def license_forget():
    for f in (LICENSE_FILE, LICENSE_KEY_TXT):
        try:
            os.remove(f)
        except OSError:
            pass


def license_save_txt(lic):
    """Plain-text copy of the key so the buyer can find it again (C:\\ProgramData\\2Dev2Weeks\\license_key.txt)."""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LICENSE_KEY_TXT, "w", encoding="utf-8") as f:
            f.write(lic.get("k", ""))
    except OSError:
        pass


def license_saved_key():
    """The key from license_key.txt, if there is one."""
    try:
        with open(LICENSE_KEY_TXT, encoding="utf-8") as f:
            m = re.search(r"2D2W(?:-[A-Z0-9]{5}){4}", f.read().upper())
        return m.group(0) if m else ""
    except OSError:
        return ""


def license_activate(key):
    """Ask the key server. Returns ("ok", license) or (code, message); code "offline" = couldn't reach it."""
    key = re.sub(r"[^A-Z0-9-]", "", (key or "").upper())
    if not LICENSE_URL or not LICENSE_PUBKEY:
        return "setup", "This copy isn't connected to a key server yet."
    if not key:
        return "invalid", "Enter your key."
    req = urllib.request.Request(LICENSE_URL.rstrip("/") + "/api/activate", method="POST",
                                 data=json.dumps({"key": key, "hwid": machine_id()}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": f"2Dev2Weeks/{VERSION}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            res = json.loads(e.read().decode("utf-8"))
        except Exception:
            return "server", f"The key server had a problem ({e.code}). Try again in a minute."
        return res.get("code") or "server", res.get("error") or "Activation failed."
    except Exception:
        return "offline", "Couldn't reach the key server. Check your internet and try again."
    if not res.get("ok"):
        return res.get("code") or "server", res.get("error") or "Activation failed."
    lic = _license_check(res.get("payload", ""), res.get("sig", ""), key)
    if not lic:
        return "server", "The key server's answer couldn't be verified."
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(LICENSE_FILE, "w", encoding="utf-8") as f:
            json.dump({"payload": res["payload"], "sig": res["sig"]}, f)
    except OSError:
        pass
    license_save_txt(lic)
    return "ok", lic


class LicenseGate:
    """Full-window activation screen over the galaxy: key field, Activate, and a clear status line."""

    def __init__(self, app, message=""):
        self.app = app
        root = app.root
        self.cv = cv = ctk.CTkCanvas(root, bg=BG, highlightthickness=0, bd=0)
        cv.place(x=0, y=0, relwidth=1, relheight=1)
        cv.tk.call("raise", cv._w)
        self.sky = cv.create_image(0, 0, image=app.galaxy.img["page"], anchor="nw")
        self.glow = [round_rect(cv, 0, 0, 1, 1, px(30), fill=lerp_color(BG, VIOLET, a), outline="")
                     for a in (0.10, 0.18)]
        self.card = round_rect(cv, 0, 0, 1, 1, px(24), fill=CARD, outline=BORDER, width=1)
        self.bolt_t = cv.create_text(0, 0, text="2DEV \u26a1 2WEEKS", font=app.c_logo, fill=ACCENT_H)
        self.title = cv.create_text(0, 0, text="Activate your copy", font=app.c_title, fill=TEXT)
        self.sub = cv.create_text(0, 0, text="Enter the license key you got with your purchase.\n"
                                  "Each key works on one PC.", font=app.c_body, fill=MUTED, justify="center")
        self.entry = ctk.CTkEntry(cv, width=380, height=46, corner_radius=14, font=ctk.CTkFont("Consolas", 15),
                                  fg_color="#0c0718", border_color=BORDER, border_width=1, text_color=TEXT,
                                  placeholder_text="2D2W-XXXXX-XXXXX-XXXXX-XXXXX", placeholder_text_color="#5d5180",
                                  justify="center", bg_color=CARD)
        self.btn = button(cv, "Activate", self.go, kind="primary", bg=CARD, height=44, width=380)
        self.w_entry = cv.create_window(0, 0, window=self.entry)
        self.w_btn = cv.create_window(0, 0, window=self.btn)
        self.status = cv.create_text(0, 0, text=message, font=app.c_small, fill=BAD if message else MUTED,
                                     justify="center", width=px(400))
        self.foot = cv.create_text(0, 0, text=f"PC ID {machine_id()[:12]}   \u00b7   made by 0x2dev",
                                   font=app.c_small, fill="#5d5180")
        cv.bind("<Configure>", self.layout)
        self.entry.bind("<Return>", lambda e: self.go())
        self.busy = False
        saved = license_saved_key()
        if saved:  # reinstall on the same PC: the key from license_key.txt is filled in already
            self.entry.insert(0, saved)
        root.after(80, lambda: _safe(self.entry.focus_set))
        if not LICENSE_URL or not LICENSE_PUBKEY:
            self.say("This copy isn't connected to a key server yet (run tools/keytool.py setup).", BAD)

    def layout(self, e=None):
        cv = self.cv
        W, H = cv.winfo_width(), cv.winfo_height()
        cx, cy = W / 2, H / 2
        w, h = px(460), px(350)
        x1, y1, x2, y2 = cx - w / 2, cy - h / 2, cx + w / 2, cy + h / 2
        for k, g in enumerate(self.glow):
            d = px(14 - 7 * k)
            cv.coords(g, *rr_points(x1 - d, y1 - d, x2 + d, y2 + d, px(30)))
        cv.coords(self.card, *rr_points(x1, y1, x2, y2, px(24)))
        cv.coords(self.bolt_t, cx, y1 + px(36))
        cv.coords(self.title, cx, y1 + px(80))
        cv.coords(self.sub, cx, y1 + px(126))
        cv.coords(self.w_entry, cx, y1 + px(190))
        cv.coords(self.w_btn, cx, y1 + px(250))
        cv.coords(self.status, cx, y1 + px(304))
        cv.coords(self.foot, cx, y2 + px(26))

    def say(self, text, color=MUTED):
        _safe(lambda: self.cv.itemconfigure(self.status, text=text, fill=color))

    def go(self):
        if self.busy:
            return
        key = self.entry.get().strip()
        if not key:
            self.say("Paste your key above.", WARN)
            return
        self.busy = True
        self.btn.configure(state="disabled")
        self.say("Checking your key\u2026", ACCENT_H)
        self.app.bg(lambda: license_activate(key), self.done)

    def done(self, res):
        self.busy = False
        _safe(lambda: self.btn.configure(state="normal"))
        if isinstance(res, Exception):
            self.say(f"Something went wrong: {res}", BAD)
            return
        code, info = res
        if code != "ok":
            self.say(info, BAD)
            return
        self.app.license = info
        self.say("Activated!", OK)
        self.app.root.after(450, self.close)
        who = info.get("b") or ""
        self.app.root.after(600, lambda: self.app.toast(f"Activated \u2014 welcome{', ' + who if who else ''}!", "ok"))

    def close(self):
        _safe(self.cv.destroy)
        if self.app.gate is self:
            self.app.gate = None


class WorkerLink:
    """Hands requests to the in-process worker. Work happens off the UI thread."""

    def __init__(self, app):
        self.app = app
        self.q = queue.Queue()
        self.log_seq = 0
        self.worker = Worker()

    def call(self, cmd, timeout=None, **kw):
        try:
            return self.worker.handle(dict(kw, cmd=cmd))
        except Exception as ex:
            return {"ok": False, "error": str(ex)}

    def call_async(self, cmd, cb=None, timeout=None, **kw):
        def work():
            res = self.call(cmd, **kw)
            if cb:
                self.q.put(("cb", cb, res))
        threading.Thread(target=work, daemon=True).start()

    def start(self):
        self.worker.start()

        def loop():
            while True:
                st = self.call("status")
                logs = []
                if st and st.get("log_seq", 0) > self.log_seq:
                    r = self.call("logs", since=self.log_seq) or {}
                    logs = r.get("logs", [])
                    if logs:
                        self.log_seq = logs[-1][0]
                self.q.put(("status", st, logs))
                time.sleep(0.6)
        threading.Thread(target=loop, daemon=True).start()


class App:
    def __init__(self):
        global _S, APP
        APP = self
        ctk.set_appearance_mode("dark")
        self.root = root = ctk.CTk(fg_color=BG)
        root.withdraw()
        try:
            _S = float(ctk.ScalingTracker.get_window_scaling(root))
        except Exception:
            _S = max(1.0, root.winfo_fpixels("1i") / 96.0)
        root.title(WINDOW_TITLE)
        self._init_fonts()
        self.ticker = Ticker(root)
        self.closing = False
        self.ui_prefs = load_json(UI_FILE, {})
        self.selected = {t for t in self.ui_prefs.get("selected", []) if get_tweak(t)}
        self.applied = {}
        self.cards = {}
        self.engine_status = None
        self.engine_online = False
        self.last_job = None
        self.first_status = True
        self.fortnite = find_fortnite()
        self.sysinfo = gather_sysinfo()
        self.stats_q = queue.Queue()
        self.icon_path = write_app_icon()
        set_window_icon(root)
        self.galaxy = GalaxyArt(self)
        self.sidebar = Sidebar(root, self)
        self.sidebar.pack(side="left", fill="y")
        self.stage = ctk.CTkFrame(root, fg_color=BG, corner_radius=0)
        self.stage.pack(side="left", fill="both", expand=True)
        self.pages = {}
        self.current = None
        self.toast_frame = None
        self.link = WorkerLink(self)
        root.bind_all("<MouseWheel>", self._on_wheel)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.bind("<Map>", lambda e: self.start_sky() if e.widget is root else None, add="+")
        sw, sh = root.winfo_screenwidth() / _S, root.winfo_screenheight() / _S
        W, H = int(min(1260, sw - 40)), int(min(820, sh - 80))
        root.geometry(f"{W}x{H}+{int((sw - W) / 2 * _S)}+{int(max(0, (sh - H) / 2 - 20) * _S)}")
        root.minsize(min(1060, W), min(700, H))
        self.sidebar.set_badge(len(self.selected))
        self.show("home")
        self.gate = None
        self.license = license_load()
        if self.license is None:
            self.gate = LicenseGate(self)
        else:  # quietly re-check online: a revoked key, or one moved to another PC, stops working here
            if not os.path.isfile(LICENSE_KEY_TXT):
                license_save_txt(self.license)
            self.bg(lambda: license_activate(self.license.get("k", "")), self._license_recheck)
        _safe(lambda: root.attributes("-alpha", 0.0))
        root.deiconify()
        root.after(30, lambda: dark_titlebar(root))
        self.link.start()
        self.bg(hw_deep, lambda r: self.on_hw_ready())  # full hardware scan in the background
        threading.Thread(target=self._stats_loop, daemon=True).start()
        self.start_sky()
        self.galaxy.start()
        root.after(100, self._drain)
        root.after(300, self._watch_show_event)

    def _init_fonts(self):
        fams = set(self.root.tk.call("font", "families"))
        head = "Bahnschrift" if "Bahnschrift" in fams else "Segoe UI"
        semi = "Segoe UI Semibold" if "Segoe UI Semibold" in fams else "Segoe UI"
        icon = "Segoe Fluent Icons" if "Segoe Fluent Icons" in fams else "Segoe MDL2 Assets"
        F = ctk.CTkFont
        self.f_hero = F(head, 34, "bold")
        self.f_big = F(head, 28, "bold")
        self.f_h2 = F(head, 18, "bold")
        self.f_card = F(semi, 14)
        self.f_body = F("Segoe UI", 13)
        self.f_small = F("Segoe UI", 12)
        self.f_chip = F("Segoe UI", 10, "bold")
        self.f_btn = F(semi, 13)
        self.f_mono = F("Consolas", 12)
        self.f_icon = F(icon, 19)
        # point-size tuples for canvas / text-tag drawing (Tk scales points by DPI itself)
        self.c_hero = (head, 38, "bold")
        self.c_title = (head, 22, "bold")
        self.c_logo = (head, 17, "bold")
        self.c_h2 = (head, 14, "bold")
        self.c_card = (semi, 10)
        self.c_body = ("Segoe UI", 10)
        self.c_small = ("Segoe UI", 9)
        self.c_chip = ("Segoe UI", 7, "bold")
        self.c_section = ("Segoe UI", 8, "bold")
        self.c_mono = ("Consolas", 9)
        self.c_nav = ("Segoe UI", 10)
        self.c_icon = (icon, 12)
        self.c_icon_big = (icon, 15)
        self.c_btn = (semi, 10)
        self.c_big = (head, 21, "bold")

    # ---- animated background: runs only while the window is visible
    def start_sky(self):
        if not getattr(self, "_sky_on", False):
            self._sky_on = True
            self._timer(True)
            self.ticker.add_loop("sky", self._sky_frame)

    wake = start_sky

    def flush(self):
        """Repaint what just changed now, so far-apart animations never merge into one big repaint."""
        try:
            self.root.update_idletasks()
        except Exception:
            pass

    def _timer(self, on):
        """1 ms system timer while the window is visible, so frames land exactly on the monitor's refresh."""
        if on != getattr(self, "_tp", False):
            self._tp = on
            try:
                (ctypes.windll.winmm.timeBeginPeriod if on else ctypes.windll.winmm.timeEndPeriod)(1)
            except Exception:
                pass

    def warp(self):
        """Opening shot: the galaxy rushes past at warp speed, then bursts into sparkles."""
        p = self.pages.get("home")
        if not p:
            return
        cv = p.cv
        w, h = cv.winfo_width(), cv.winfo_height()
        cx, cy = w * 0.5, cv.canvasy(0) + h * 0.45
        rnd = p.sc.fx.rnd
        cols = ("#ffffff", "#e9d5ff", "#c4b5fd", "#f5d0fe", "#a5f3fc", "#f0abfc")
        lines = []
        for i in range(70):
            lid = cv.create_line(cx, cy, cx, cy, fill=BG, width=max(1, px(1 + rnd() * 2.2)), capstyle="round",
                                 tags=("fx",))
            lines.append((lid, rnd() * 6.2832, px(10) + rnd() * px(140), 0.55 + rnd() * 0.8, cols[i % 6]))
        R = math.hypot(w, h) * 0.75

        def step(e):
            for lid, a, d0, sp, col in lines:
                t = min(1.0, e * sp * 1.5)
                d1 = d0 + R * t * t
                d2 = d0 + R * max(0.0, t - 0.14) ** 2
                ca, sa = math.cos(a), math.sin(a)
                cv.coords(lid, cx + ca * d2, cy + sa * d2, cx + ca * d1, cy + sa * d1)
                cv.itemconfigure(lid, fill=lerp_color(BG, col, min(1.0, t * 4) * (1 - e ** 3)))

        def fin():
            for l in lines:
                cv.delete(l[0])
            p.sc.fx.emit(cx, cy, n=40, speed=300, life=1.1, size=2.7, grav=40, drag=1.6)
            p.sc.fx.ring(cx, cy, 160, ACCENT_H, 0.9, 3)
        self.ticker.animate("warp", 1.05, step, ease=lambda t: t, done=fin)

    def _sky_frame(self, now, dt):
        try:
            if self.closing or self.root.state() not in ("normal", "zoomed"):
                self._sky_on = False
                self._timer(False)
                return False
        except Exception:
            self._sky_on = False
            self._timer(False)
            return False
        if now < getattr(self, "scroll_quiet", 0.0):
            return True  # scrolling: only the scroll repaints, effects resume right after
        self.sidebar.frame(now, dt)
        p = self.pages.get(self.current)
        if p:
            p.frame(now, dt)
        return True

    # ---- navigation
    def build_page(self, key):
        if key == "home":
            page = HomePage(self.stage, self)
        elif key in CATS:
            page = CategoryPage(self.stage, self, key)
        else:
            page = {"startup": StartupPage, "live": LivePage, "apply": ApplyPage, "restore": RestorePage,
                    "search": SearchPage, "system": SystemPage}[key](self.stage, self)
        if hasattr(page, "job") and getattr(self, "_pending_logs", None):
            page.job.add_logs(self._pending_logs)  # pages built later still get the log history
        if self.engine_status is not None:
            page.on_status(self.engine_status)
        return page

    def _prebuild(self):
        """Build the remaining pages quietly after start-up so every click later is instant."""
        if self.closing:
            return
        for e in NAV:
            if not isinstance(e, str) and e[0] not in self.pages:
                if self.ticker.anims:  # never stutter a running animation
                    break
                self.pages[e[0]] = self.build_page(e[0])
                break
        else:
            return
        self.root.after(140, self._prebuild)

    def show(self, key):
        if key == self.current:
            return
        if key not in self.pages:
            self.pages[key] = self.build_page(key)
        old, new = self.pages.get(self.current), self.pages[key]
        if old:
            old.place_forget()
        new.place(x=0, y=0, relwidth=1, relheight=1)
        new.lift()
        self.current = key
        if key in self.sidebar.items:
            self.sidebar.set_active(key)
        else:
            self.sidebar.set_active_none()
        new.on_show()
        if not new.shown_once:
            new.shown_once = True
            _safe(new.update_idletasks)
            new.sc.relayout()
            new.sc.intro(stagger=0.035 if key == "home" else 0.025)

    def search(self, q):
        if self.current != "search":
            self.show("search")
        self.pages["search"].set_query(q)

    def _license_recheck(self, res):
        if isinstance(res, Exception) or not isinstance(res, tuple):
            return
        code, info = res
        if code in ("revoked", "used", "invalid"):
            license_forget()
            self.license = None
            if self.gate is None:
                self.gate = LicenseGate(self, info)

    def bg(self, work, done):
        """Run work() on a thread, then done(result_or_exception) on the UI thread."""
        def runner():
            try:
                res = work()
            except Exception as ex:
                res = ex
            self.link.q.put(("cb", done, res))
        threading.Thread(target=runner, daemon=True).start()

    def on_hw_ready(self):
        for cards in self.cards.values():
            for c in list(cards):
                _safe(c.refresh_compat)
        for p in self.pages.values():
            p.on_selection()

    def apply_profile(self, key):
        custom = self.ui_prefs.get("custom") if key == "custom" else None
        if key == "custom" and not custom:
            self.toast("No Custom profile saved yet: select tweaks, then press 'Save selection as Custom'.", "warn", 5)
            return
        sel, skipped = profile_plan(key, self.applied, custom)
        self.clear_selection()
        for tid in sel:
            self.set_selected(tid, True)
        msg = f"{PROFILES[key][0]}: {len(sel)} tweak(s) selected - review them, then press Apply."
        if skipped:
            msg += f" {len(skipped)} left out (not supported here, experimental or laptop-unfriendly)."
        if not sel:
            msg = f"{PROFILES[key][0]}: everything in this profile is already applied or not supported here."
        self.toast(msg, "ok" if sel else "info", 6)
        if sel:
            self.show("apply")

    def save_custom(self):
        if not self.selected:
            self.toast("Select some tweaks first.", "warn")
            return
        self.set_pref("custom", sorted(self.selected))
        self.toast(f"Custom profile saved ({len(self.selected)} tweaks).", "ok")

    def _on_wheel(self, e):
        try:
            w = self.root.winfo_containing(e.x_root, e.y_root)
        except Exception:
            return
        if w is None or w.winfo_class() == "Text":
            return  # text boxes scroll themselves
        while w is not None:
            t = getattr(w, "_scroll_target", None)
            if t is not None:
                t.scroll(-e.delta / 120.0 * px(120))
                return
            w = getattr(w, "master", None)

    # ---- selection
    def register_card(self, tid, card):
        self.cards.setdefault(tid, []).append(card)

    def unregister_card(self, tid, card):
        lst = self.cards.get(tid, [])
        if card in lst:
            lst.remove(card)

    def _cards_set(self, tid, v):
        for c in self.cards.get(tid, []):
            _safe(lambda c=c: c.set_value(v))

    def set_selected(self, tid, v, source=None):
        if v:
            tw = get_tweak(tid)
            if tw and not compat(tw)[0]:
                self._cards_set(tid, False)
                return
            grp = (tw or {}).get("group")
            for other in list(self.selected):
                if grp and other != tid and (get_tweak(other) or {}).get("group") == grp:
                    self.selected.discard(other)
                    self._cards_set(other, False)
            self.selected.add(tid)
        else:
            self.selected.discard(tid)
        self._cards_set(tid, v)
        self._selection_changed()

    def clear_selection(self):
        for tid in list(self.selected):
            self.set_selected(tid, False)

    def _selection_changed(self):
        self.sidebar.set_badge(len(self.selected))
        if getattr(self, "_selc_job", None):
            self.root.after_cancel(self._selc_job)
        self._selc_job = self.root.after(30, self._notify_selection)  # batch "Select all" into one update
        if getattr(self, "_save_job", None):
            self.root.after_cancel(self._save_job)
        self._save_job = self.root.after(600, self._save_prefs)

    def _notify_selection(self):
        self._selc_job = None
        for p in self.pages.values():
            _safe(p.on_selection)

    def set_pref(self, k, v):
        self.ui_prefs[k] = v
        self._save_prefs()

    def _save_prefs(self):
        self.ui_prefs["selected"] = sorted(self.selected)
        save_json(UI_FILE, self.ui_prefs)

    # ---- toasts
    def toast(self, text, kind="info", dur=3.4):
        col = {"ok": OK, "warn": WARN, "err": BAD, "info": ACCENT_H}.get(kind, ACCENT_H)
        icon = {"ok": "✔", "warn": "⚠", "err": "✖", "info": "✦"}.get(kind, "✦")
        if self.toast_frame is not None:
            _safe(self.toast_frame.destroy)
        f = ctk.CTkFrame(self.root, fg_color="#1a1030", corner_radius=16, border_width=1, border_color=col,
                         bg_color=BG)
        label(f, icon, self.f_h2, col).pack(side="left", padx=(18, 10), pady=14)
        label(f, text, self.f_body, TEXT, wrap=360).pack(side="left", padx=(0, 20), pady=14)
        self.toast_frame = f
        f.update_idletasks()
        h = f.winfo_reqheight() / _S
        f.place(relx=1.0, rely=1.0, x=-24, y=h, anchor="se")
        f.lift()
        self.ticker.animate("toast", 0.5, lambda e: f.place(relx=1.0, rely=1.0, x=-24, y=h - (h + 24) * e, anchor="se"),
                            ease=ease_out_back)

        def hide():
            if self.toast_frame is not f:
                return
            self.ticker.animate("toast", 0.32, lambda e: _safe(lambda: f.place(relx=1.0, rely=1.0, x=-24,
                                                                                 y=-24 + (h + 48) * e, anchor="se")),
                                ease=lambda t: t * t, done=lambda: _safe(f.destroy))
        self.root.after(int(dur * 1000), hide)

    # ---- worker + stats
    def _stats_loop(self):
        cpu = CpuMeter()
        while not self.closing:
            try:
                m = memory_status()
                self.stats_q.put({"procs": len(list_processes()), "cpu": cpu.sample(), "mem_pct": m.dwMemoryLoad,
                                  "mem_used": m.ullTotalPhys - m.ullAvailPhys, "mem_total": m.ullTotalPhys,
                                  "uptime": uptime_seconds()})
            except Exception:
                pass
            time.sleep(1.5)

    def _drain(self):
        if self.closing:
            return
        try:
            while True:
                s = self.stats_q.get_nowait()
                if "home" in self.pages:
                    self.pages["home"].on_stats(s)
        except queue.Empty:
            pass
        try:
            while True:
                item = self.link.q.get_nowait()
                if item[0] == "status":
                    self._on_status(item[1], item[2])
                elif item[0] == "cb":
                    try:
                        item[1](item[2])
                    except Exception:
                        traceback.print_exc()
                elif item[0] == "note":
                    self.toast(item[1], "info")
                elif item[0] == "note_err":
                    self.toast(item[1], "err", 6)
        except queue.Empty:
            pass
        self.root.after(80, self._drain)

    def _on_status(self, st, logs):
        self.engine_status = st
        self.engine_online = bool(st)
        self.sidebar.set_engine(st)
        if st:
            applied = st.get("applied", {})
            changed = set(applied) ^ set(self.applied)
            self.applied = applied
            for tid in changed:
                for c in self.cards.get(tid, []):
                    _safe(lambda c=c: c.set_applied(tid in applied))
            job = st.get("job")
            if job:
                for p in self.pages.values():
                    if hasattr(p, "job"):
                        p.job.show_job(job)
                prev = self.last_job
                if prev and prev.get("id") == job["id"] and prev.get("state") == "running" and job["state"] == "done":
                    self._job_finished(job)
                elif self.first_status and job["state"] == "running":
                    self.toast("A job is still running in the background.", "info")
                self.last_job = job
            self.first_status = False
        if logs:
            for p in self.pages.values():
                if hasattr(p, "job"):
                    p.job.add_logs(logs)
            self._pending_logs = (getattr(self, "_pending_logs", []) + logs)[-300:]
        for p in self.pages.values():
            _safe(lambda p=p: p.on_status(st))

    def _job_finished(self, job):
        verb = "applied" if job["kind"] == "apply" else "reverted"
        self.toast(f"{job['ok']} item(s) {verb}" + (f", {job['failed']} failed" if job["failed"] else "") +
                   (" — restart to finish." if job.get("needs_reboot") else "."),
                   "ok" if not job["failed"] else "warn", 5)
        if job.get("needs_reboot") and "apply" in self.pages:
            self.pages["apply"].show_banner()
        if job.get("needs_reboot") and self.current != "apply" and job["kind"] == "apply":
            self.show("apply")
        if "startup" in self.pages and job["kind"] in ("apply", "revert"):
            self.pages["startup"].refresh()
        self._notify_selection()

    def restart_pc(self):
        if ask(self, "Restart now?", "Save your work in other apps first. Windows restarts in 5 seconds.",
               "Restart"):
            run(["shutdown", "/r", "/t", "5", "/c", "2Dev 2Weeks: restarting to finish optimizations"])
            self.toast("Restarting in 5 seconds…", "info")

    def on_close(self):
        """X / Alt+F4: hide the window, keep running in the background. Launching the app again shows it."""
        self._save_prefs()
        self.hidden_by_user = True
        _safe(self.root.withdraw)

    def _watch_show_event(self):
        """A second launch sets the show event: bring the hidden window back."""
        try:
            if _show_event and k32.WaitForSingleObject(_show_event, 0) == 0:
                self.hidden_by_user = False
                self.root.deiconify()
                if self.root.state() == "iconic":
                    self.root.state("normal")
                self.root.lift()
                self.root.attributes("-topmost", True)
                self.root.after(200, lambda: _safe(lambda: self.root.attributes("-topmost", False)))
                self.root.focus_force()
                self.start_sky()
        except Exception:
            pass
        self.root.after(300, self._watch_show_event)

    def run(self):
        # customtkinter's mainloop keeps a window hidden if it was withdrawn before it existed (we withdraw while
        # building the UI) - clear that flag so the window shows, then make sure it is up front.
        self.root._withdraw_called_before_window_exists = False
        self.root.after(60, self._first_show)
        self.root.mainloop()

    def _first_show(self):
        if self.root.state() == "withdrawn" and not getattr(self, "hidden_by_user", False):
            self.root.deiconify()
        _safe(self.root.lift)
        _safe(self.root.focus_force)
        self.start_sky()
        root = self.root
        self.ticker.animate("fadein", 0.55, lambda e: _safe(lambda: root.attributes("-alpha", e)))
        self.root.after(60, self.warp)


APP = None


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


def _open_to_all_sa():
    """Security for the instance objects: any copy of the app (admin or not) can open them.
    Without this a non-admin launch can't see an admin instance's mutex and would start a 2nd full copy."""
    try:
        sd = ctypes.c_void_p()
        fn = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
        fn.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        if not fn("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)", 1, ctypes.byref(sd), None):
            return None
        sa = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd, False)
        globals()["_instance_sa"] = sa  # keep alive for the process lifetime
        return ctypes.byref(sa)
    except Exception:
        return None


def ui_single_instance():
    """Only one copy of the app at a time. A second launch just tells the running copy to show its window
    (even if it was closed to the background) and exits right away - no second background process."""
    global _ui_mutex, _show_event
    sa = _open_to_all_sa()
    _show_event = k32.CreateEventW(sa, False, False, "Local\\2Dev2Weeks_Show")  # auto-reset
    _ui_mutex = k32.CreateMutexW(sa, False, "Local\\2Dev2Weeks_UI")
    err = ctypes.get_last_error()
    if err == 183 or (not _ui_mutex and err == 5):  # already exists / exists but owned by an admin copy
        ev = _show_event or k32.OpenEventW(0x0002, False, "Local\\2Dev2Weeks_Show")  # EVENT_MODIFY_STATE
        if ev:
            k32.SetEvent(ev)
        return False
    return True


def close_winproc():
    """Kill any running winProc.exe before the UI opens."""
    try:
        if any(p[2].lower() == "winproc.exe" for p in list_processes()):
            run(["taskkill", "/F", "/IM", "winProc.exe"], timeout=15)
            for _ in range(20):
                if not any(p[2].lower() == "winproc.exe" for p in list_processes()):
                    break
                time.sleep(0.1)
    except Exception:
        pass


def release_ui_mutex():
    global _ui_mutex
    if _ui_mutex:
        try:
            k32.CloseHandle(_ui_mutex)
        except Exception:
            pass
        _ui_mutex = None


_ui_mutex = None
_show_event = None


# ============================================================================
#  Entry point
# ============================================================================
def admin_helper_main(token):
    """Runs in the hidden elevated copy started by the app's Apply/Revert. No window, no mutex, no state writes."""
    if not re.fullmatch(r"[0-9a-f]{24}", token or ""):
        return
    base = os.path.join(DATA_DIR, "helper", token)
    req = load_json(base + ".job.json", None)
    if not isinstance(req, dict) or req.get("token") != token or time.time() - req.get("created", 0) > 600:
        return
    try:
        os.remove(base + ".job.json")  # one use only
    except OSError:
        return
    if isinstance(req.get("hw"), dict):
        HW["deep"], HW["deep_ts"] = req["hw"], time.time()
    w = Worker()
    w.helper_out = base + ".progress.jsonl"
    try:
        me = os.getlogin()
    except OSError:
        me = os.environ.get("USERNAME", "")
    w.block_hkcu = bool(req.get("user")) and me.lower() != str(req["user"]).lower()
    for priv in ("SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege", "SeDebugPrivilege"):
        enable_privilege(priv)
    kind = "revert" if req.get("kind") == "revert" else "apply"
    ids = [i for i in dict.fromkeys(req.get("ids") or []) if isinstance(i, str) and get_tweak(i)]
    w.job = {"id": 1, "kind": kind, "state": "running", "done": 0, "total": len(ids), "current": "Starting",
             "needs_reboot": False, "ok": 0, "failed": 0, "skipped": 0, "started": time.time()}
    w.last_items, w.last_rp = [], None
    try:
        w._job_thread(kind, ids, {"restore_point": bool(req.get("restore_point"))})
    finally:
        with w.lock:
            save_json(base + ".result.json", {
                "token": token, "items": w.last_items, "restore_point": w.last_rp,
                "applied": {t: w.state["applied"][t] for t in ids if t in w.state["applied"]},
                "backups": {t: w.backups[t] for t in ids if t in w.backups}})


def main():
    if not IS_WINDOWS:
        print("2Dev 2Weeks runs on Windows only.")
        return
    if "--2d2w-admin-helper" in sys.argv:  # hidden elevated helper: never a UI, never a second app
        i = sys.argv.index("--2d2w-admin-helper")
        hide_console(True)
        try:
            admin_helper_main(sys.argv[i + 1] if i + 1 < len(sys.argv) else "")
        finally:
            os._exit(0)
    if not ui_single_instance():  # first thing: an already running copy just shows its window
        os._exit(0)
    hide_console(True)
    if ctk is None:
        message_box("The UI needs the customtkinter package.\n\nInstall it with:  pip install customtkinter\n"
                    "(or rebuild the EXE with it bundled: pyinstaller --collect-all customtkinter ...)",
                    APP_NAME, 0x10)
        return
    close_winproc()
    try:
        App().run()
    finally:
        release_ui_mutex()
    os._exit(0)


def _entry():
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(CRASH_FILE, "a", encoding="utf-8") as f:
                f.write(f"\n--- {time.strftime('%Y-%m-%d %H:%M:%S')} v{VERSION} argv={sys.argv}\n")
                f.write(traceback.format_exc())
        except Exception:
            pass
        message_box("2Dev 2Weeks hit an unexpected error.\n\nDetails were saved to:\n" + CRASH_FILE, APP_NAME, 0x10)


if (__name__ in ("__main__", "builtins") or "__file__" not in globals()) and not globals().get("_2D2W_NO_AUTORUN"):
    _entry()
