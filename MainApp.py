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
    import tkinter as tk
    from tkinter import font as tkfont
    from tkinter import messagebox
    from tkinter import ttk, filedialog
except Exception:
    tk = None

# ============================================================================
#  Constants
# ============================================================================
APP_NAME = "2Dev 2Weeks"
APP_ID = "2Dev2Weeks"
VERSION = "2.0.0"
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
#  UI
# ============================================================================
BG = "#0b1119"
SIDEBAR = "#0d141e"
CARD = "#111a26"
CARD_H = "#152030"
BORDER = "#1b2737"
BORDER_H = "#2a3d55"
BORDER_SEL = "#147086"
TEXT = "#eef3f8"
MUTED = "#8b98aa"
DIM = "#566377"
ACCENT = "#22d3ee"
ACCENT_H = "#7ae8fa"
ACCENT_DEEP = "#0d3542"
ACCENT_INK = "#03161c"
OK = "#34d399"
WARN = "#fbbf24"
BAD = "#f87171"
TRACK_OFF = "#233144"
NAV_HOVER = "#121c29"
NAV_ACTIVE = "#102632"

CHIPS = {
    "common": ("#162231", "#93a5ba", "COMMON"), "uncommon": ("#0c2f3b", ACCENT, "UNCOMMON"),
    "reboot": ("#2b2414", WARN, "RESTART"), "applied": ("#0f2d24", OK, "APPLIED"),
    "rec": ("#0c2f3b", ACCENT_H, "\u2605 RECOMMENDED"), "oneshot": ("#1c1f3b", "#a5b4fc", "ONE-TIME"),
    "startup": ("#162231", "#93a5ba", "STARTUP"), "disabled": ("#2a1a1e", BAD, "ALREADY DISABLED"),
    "safe": ("#0f2d24", OK, "SAFE"), "advanced": ("#2b2414", WARN, "ADVANCED"),
    "experimental": ("#2a1a35", "#c4a5fc", "EXPERIMENTAL"), "na": ("#2a1a1e", BAD, "NOT SUPPORTED"),
}

NAV = [("dash", "Dashboard", "\uE80F"), "OPTIMIZE",
       ("fortnite", "Fortnite", "\uE7FC"), ("power", "Power & CPU", "\uE7E8"),
       ("procs", "Processes & Services", "\uE9D9"), ("network", "Network & Latency", "\uE774"),
       ("visual", "Visuals & Input", "\uE790"), ("privacy", "Privacy & Background", "\uE72E"),
       ("cleanup", "Storage & Cleanup", "\uE74D"), ("startup", "Startup Apps", "\uE768"), "BOOST & TOOLS",
       ("live", "Live Booster", "\uE945"), ("system", "System Tools", "\uE90F"), "FINISH",
       ("apply", "Apply", "\uE73E"), ("restore", "Restore", "\uE777")]

BOLT = [(0.56, 0.0), (0.0, 0.58), (0.40, 0.58), (0.20, 1.0), (1.0, 0.36), (0.58, 0.36), (0.88, 0.0)]

_S = 1.0


def px(v):
    return int(round(v * _S))


_rgb_cache = {}


def hex2rgb(h):
    r = _rgb_cache.get(h)
    if r is None:
        s = h.lstrip("#")
        r = _rgb_cache[h] = (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
    return r


def lerp_color(a, b, t):
    t = 0.0 if t < 0 else 1.0 if t > 1 else t
    ra, rb = hex2rgb(a), hex2rgb(b)
    return "#%02x%02x%02x" % tuple(int(ra[i] + (rb[i] - ra[i]) * t) for i in range(3))


def ease_out(t):
    return 1 - (1 - t) ** 3


def ease_in_out(t):
    return 4 * t * t * t if t < 0.5 else 1 - (-2 * t + 2) ** 3 / 2


def ease_out_back(t):
    c1 = 1.70158
    c3 = c1 + 1
    return 1 + c3 * (t - 1) ** 3 + c1 * (t - 1) ** 2


def rr_points(x1, y1, x2, y2, r):
    r = max(0, min(r, (x2 - x1) / 2, (y2 - y1) / 2))
    return [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2, x2 - r, y2, x1 + r, y2,
            x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]


def round_rect(c, x1, y1, x2, y2, r, **kw):
    return c.create_polygon(rr_points(x1, y1, x2, y2, r), smooth=True, splinesteps=16, **kw)


def draw_bolt(c, x, y, w, h, fill, outline="", width=0):
    pts = []
    for a, b in BOLT:
        pts += [x + a * w, y + b * h]
    return c.create_polygon(pts, fill=fill, outline=outline, width=width, joinstyle="miter")


def draw_logo(c, app, cx, top, size, bg):
    """Logo: '2DEV / 2WEEKS / PC TWEAKER' with cyan bolts, drawn natively so it is crisp at any DPI."""
    f = tkfont.Font(family=app.head_family, size=size, weight="bold")
    lh = f.metrics("ascent")
    w1 = f.measure("2DEV")
    w2 = f.measure("2")
    x0 = cx - w1 / 2
    c.create_text(x0, top, text="2DEV", font=f, fill=TEXT, anchor="nw")
    bh, bw = lh * 0.86, lh * 0.62
    b1 = draw_bolt(c, x0 + w2 - bw * 0.42, top + lh * 0.12, bw, bh, ACCENT, outline=bg, width=max(2, px(3)))
    b2 = draw_bolt(c, x0 + w1 + px(3), top + lh * 0.40, bw * 0.58, bh * 0.58, ACCENT)
    c.create_text(cx, top + lh * 1.0, text="2WEEKS", font=f, fill=TEXT, anchor="n")
    c.create_text(cx, top + lh * 2.1, text="P C   T W E A K E R",
                  font=(app.body_family, max(7, int(size * 0.32)), "bold"), fill=MUTED, anchor="n")
    app._fonts_keep.append(f)
    return [b1, b2]


def make_icon(size=64):
    img = tk.PhotoImage(width=size, height=size)
    poly = [(a * 0.62 + 0.19, b * 0.74 + 0.13) for a, b in BOLT]

    def inside(x, y):
        n, j, res = len(poly), len(poly) - 1, False
        for i in range(n):
            xi, yi = poly[i]
            xj, yj = poly[j]
            if (yi > y) != (yj > y) and x < (xj - xi) * (y - yi) / (yj - yi + 1e-9) + xi:
                res = not res
            j = i
        return res

    rows = []
    for yy in range(size):
        row = []
        for xx in range(size):
            u, v = (xx + 0.5) / size, (yy + 0.5) / size
            row.append(ACCENT if inside(u, v) else "#0f1621")
        rows.append("{" + " ".join(row) + "}")
    img.put(" ".join(rows))
    return img


class Ticker:
    """One shared 60 fps animation loop for the whole UI."""

    def __init__(self, root):
        self.root = root
        self.anims = {}
        self.running = False

    def animate(self, key, dur, fn, ease=ease_out, done=None):
        self.anims[key] = [time.perf_counter(), dur, fn, ease, done]
        if not self.running:
            self.running = True
            self.root.after(0, self._tick)

    def cancel(self, key):
        self.anims.pop(key, None)

    def _tick(self):
        now = time.perf_counter()
        for key, entry in list(self.anims.items()):
            st, dur, fn, ease, done = entry
            t = 1.0 if dur <= 0 else min(1.0, (now - st) / dur)
            try:
                fn(ease(t))
            except Exception:
                self.anims.pop(key, None)
                continue
            if t >= 1.0:
                if self.anims.get(key) is entry:
                    del self.anims[key]
                if done:
                    try:
                        done()
                    except Exception:
                        pass
        if self.anims:
            self.root.after(15, self._tick)
        else:
            self.running = False


class Toggle(tk.Canvas if tk else object):
    def __init__(self, parent, app, value=False, command=None, bg=CARD, disabled=False):
        self.W, self.H = px(44), px(24)
        super().__init__(parent, width=self.W, height=self.H, bg=bg, highlightthickness=0, bd=0,
                         cursor="arrow" if disabled else "hand2")
        self.app, self.command, self.value, self.disabled = app, command, bool(value), disabled
        self.pos = 1.0 if value else 0.0
        self.track = round_rect(self, 1, 1, self.W - 1, self.H - 1, self.H / 2, fill=TRACK_OFF, outline="")
        self.knob = self.create_oval(0, 0, 1, 1, fill="#ffffff", outline="")
        self.bind("<Button-1>", lambda e: self.click())
        self._draw()

    def _draw(self):
        p = self.pos
        on = ACCENT if not self.disabled else "#1d4b57"
        self.itemconfigure(self.track, fill=lerp_color(TRACK_OFF if not self.disabled else "#1a2331", on, p))
        r = self.H / 2 - px(4)
        x = px(4) + r + p * (self.W - 2 * px(4) - 2 * r)
        y = self.H / 2
        self.coords(self.knob, x - r, y - r, x + r, y + r)
        self.itemconfigure(self.knob, fill=lerp_color("#8d9bb0" if not self.disabled else "#3b4757",
                                                      "#ffffff" if not self.disabled else "#7d8a9a", p))

    def set(self, v, animate=True):
        self.value = bool(v)
        start, target = self.pos, (1.0 if v else 0.0)
        if not animate:
            self.pos = target
            self._draw()
            return

        def step(e):
            self.pos = start + (target - start) * e
            self._draw()
        self.app.ticker.animate(("tg", id(self)), 0.22, step)

    def click(self):
        if self.disabled:
            return
        self.set(not self.value)
        if self.command:
            self.command(self.value)

    def set_bg(self, c):
        self.configure(bg=c)


class Btn(tk.Canvas if tk else object):
    STY = {"primary": (ACCENT, ACCENT_H, ACCENT_INK, None),
           "ghost": ("#152030", "#1c2b40", TEXT, BORDER),
           "soft": (ACCENT_DEEP, "#11495a", ACCENT_H, None),
           "danger": ("#2a1519", "#3b1b21", BAD, "#45222a")}

    def __init__(self, parent, app, text, command=None, kind="primary", bg=BG, width=None, height=36, icon=None):
        self.app, self.kind, self.command, self.enabled, self.hover = app, kind, command, True, 0.0
        self.font = app.f_btn
        tw = app.f_btn.measure(text) + (px(22) if icon else 0)
        self.W = width or tw + px(34)
        self.H = px(height)
        super().__init__(parent, width=self.W, height=self.H, bg=bg, highlightthickness=0, bd=0, cursor="hand2")
        fill, _, fg, ol = self.STY[kind]
        self.body = round_rect(self, 1, 1, self.W - 1, self.H - 1, px(8), fill=fill, outline=ol or fill)
        x = self.W / 2 - tw / 2
        self.ic = None
        if icon:
            self.ic = self.create_text(x + px(8), self.H / 2, text=icon, font=app.f_icon_s, fill=fg)
            x += px(22)
        self.txt = self.create_text(x, self.H / 2, text=text, font=self.font, fill=fg, anchor="w")
        self.bind("<Enter>", lambda e: self._hover(1))
        self.bind("<Leave>", lambda e: self._hover(0))
        self.bind("<ButtonPress-1>", self._press)
        self.bind("<ButtonRelease-1>", self._release)

    def _paint(self):
        fill, hov, fg, ol = self.STY[self.kind]
        if not self.enabled:
            f, t, o = "#121a25", DIM, "#1a2433"
        else:
            f = lerp_color(fill, hov, self.hover)
            t = fg
            o = lerp_color(ol or fill, hov if not ol else BORDER_H, self.hover)
        self.itemconfigure(self.body, fill=f, outline=o)
        self.itemconfigure(self.txt, fill=t)
        if self.ic:
            self.itemconfigure(self.ic, fill=t)

    def _hover(self, target):
        if not self.enabled:
            return
        start = self.hover

        def step(e):
            self.hover = start + (target - start) * e
            self._paint()
        self.app.ticker.animate(("btn", id(self)), 0.16, step)

    def _press(self, e):
        if self.enabled:
            self.move("all", 0, 1)
            self._pressed = True

    def _release(self, e):
        if getattr(self, "_pressed", False):
            self.move("all", 0, -1)
            self._pressed = False
            if self.enabled and 0 <= e.x <= self.W and 0 <= e.y <= self.H and self.command:
                self.command()

    def set_text(self, text):
        """Change the label; the button grows/shrinks to fit it."""
        self.itemconfigure(self.txt, text=text)
        tw = self.font.measure(text) + (px(22) if self.ic else 0)
        W = max(tw + px(34), getattr(self, "min_w", 0))
        if W != self.W:
            self.W = W
            self.configure(width=W)
            self.coords(self.body, *rr_points(1, 1, W - 1, self.H - 1, px(8)))
        x = self.W / 2 - tw / 2
        if self.ic:
            self.coords(self.ic, x + px(8), self.H / 2)
            x += px(22)
        self.coords(self.txt, x, self.H / 2)

    def set_enabled(self, v):
        self.enabled = bool(v)
        self.configure(cursor="hand2" if v else "arrow")
        if not v:
            self.hover = 0.0
        self._paint()


def chip(parent, kind, bg_parent):
    bg, fg, text = CHIPS[kind]
    return tk.Label(parent, text=text, bg=bg, fg=fg, font=APP.f_chip, padx=px(6), pady=0, bd=0)


class ScrollArea(tk.Frame if tk else object):
    """Canvas-backed scroll area with eased wheel scrolling and a slim auto-fading thumb."""

    def __init__(self, parent, app, bg=BG):
        super().__init__(parent, bg=bg)
        self.app, self.bg = app, bg
        self.canvas = tk.Canvas(self, bg=bg, highlightthickness=0, bd=0)
        self.bar = tk.Canvas(self, bg=bg, width=px(6), highlightthickness=0, bd=0)
        self.bar.pack(side="right", fill="y", padx=(px(4), 0))
        self.canvas.pack(side="left", fill="both", expand=True)
        self.inner = tk.Frame(self.canvas, bg=bg)
        self.win = self.canvas.create_window(0, 0, window=self.inner, anchor="nw")
        self.inner.bind("<Configure>", lambda e: self._sync())
        self.canvas.bind("<Configure>", self._on_canvas)
        self.y = 0.0
        self.target = 0.0
        self.thumb = round_rect(self.bar, 0, 0, px(6), px(40), px(3), fill=bg, outline="")
        self.thumb_t = 0.0
        self._scrollarea = self
        self.canvas._scrollarea = self

    def _on_canvas(self, e):
        self.canvas.itemconfigure(self.win, width=e.width)
        self._sync()

    def content_h(self):
        return max(1, self.inner.winfo_reqheight())

    def max_y(self):
        return max(0, self.content_h() - self.canvas.winfo_height())

    def _sync(self):
        self.canvas.configure(scrollregion=(0, 0, self.canvas.winfo_width(), max(self.content_h(),
                                                                                  self.canvas.winfo_height())))
        if self.y > self.max_y():
            self.target = self.y = self.max_y()
        self._apply_y()

    def _apply_y(self):
        h = max(self.content_h(), self.canvas.winfo_height())
        self.canvas.yview_moveto(self.y / h if h else 0)
        vh = self.canvas.winfo_height()
        if self.content_h() > vh + 2:
            th = max(px(30), vh * vh / self.content_h())
            ty = (vh - th) * (self.y / self.max_y() if self.max_y() else 0)
            self.bar.coords(self.thumb, *rr_points(0, ty, px(6), ty + th, px(3)))
        else:
            self.bar.coords(self.thumb, 0, 0, 0, 0)

    def _fade_thumb(self, show):
        start = self.thumb_t
        target = 1.0 if show else 0.0

        def step(e):
            self.thumb_t = start + (target - start) * e
            self.bar.itemconfigure(self.thumb, fill=lerp_color(self.bg, "#2a3a50", self.thumb_t))
        self.app.ticker.animate(("thumb", id(self)), 0.25, step)

    def scroll(self, delta):
        if self.max_y() <= 0:
            return
        self.target = min(max(0.0, self.target + delta), float(self.max_y()))
        start, tgt = self.y, self.target

        def step(e):
            self.y = start + (tgt - start) * e
            self._apply_y()
        self.app.ticker.animate(("scroll", id(self)), 0.28, step)
        self._fade_thumb(True)
        if getattr(self, "_hide_job", None):
            self.after_cancel(self._hide_job)
        self._hide_job = self.after(900, lambda: self._fade_thumb(False))

    def to_top(self):
        self.y = self.target = 0
        self._apply_y()


class HoverCard(tk.Frame if tk else object):
    """Flat card with an animated hover background + border."""

    def __init__(self, parent, app, pad=(16, 12)):
        super().__init__(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER)
        self.app = app
        self.h = 0.0
        self.sel = 0.0
        self._bg_widgets = [self]
        self._toggles = []
        self.bind("<Enter>", lambda e: self._hover(True))
        self.bind("<Leave>", self._leave)

    def track(self, *widgets):
        self._bg_widgets += widgets

    def _leave(self, e):
        x, y = self.winfo_pointerxy()
        w = self.winfo_containing(x, y)
        while w is not None:
            if w is self:
                return
            w = w.master
        self._hover(False)

    def _paint(self):
        bg = lerp_color(CARD, CARD_H, self.h)
        for w in self._bg_widgets:
            try:
                w.configure(bg=bg)
            except tk.TclError:
                pass
        for t in self._toggles:
            t.set_bg(bg)
        border = lerp_color(lerp_color(BORDER, BORDER_H, self.h), BORDER_SEL, self.sel)
        self.configure(highlightbackground=border, highlightcolor=border)

    def _hover(self, on):
        start, target = self.h, (1.0 if on else 0.0)

        def step(e):
            self.h = start + (target - start) * e
            self._paint()
        self.app.ticker.animate(("card", id(self)), 0.18, step)


class TweakCard(HoverCard):
    def __init__(self, parent, app, tw, disabled=False, extra_chip=None):
        super().__init__(parent, app)
        self.tw = tw
        ok_c, reason, soft = compat(tw)
        if not ok_c:
            disabled, extra_chip = True, extra_chip or "na"
        self.disabled = disabled
        self.strip = tk.Frame(self, bg=CARD, width=px(3))
        self.strip.pack(side="left", fill="y")
        right = tk.Frame(self, bg=CARD)
        right.pack(side="right", fill="y", padx=(0, px(16)))
        self.toggle = Toggle(right, app, value=tw["id"] in app.selected, disabled=disabled,
                             command=lambda v: app.set_selected(tw["id"], v, source=self))
        self.toggle.pack(expand=True)
        self._toggles.append(self.toggle)
        body = tk.Frame(self, bg=CARD)
        body.pack(side="left", fill="both", expand=True, padx=(px(13), px(10)), pady=px(11))
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        self.title = tk.Label(row, text=tw["title"], bg=CARD, fg=TEXT, font=app.f_card, anchor="w")
        self.title.pack(side="left")
        chips = tk.Frame(row, bg=CARD)
        chips.pack(side="left", padx=(px(10), 0))
        kinds = []
        if tw.get("rec"):
            kinds.append("rec")
        kinds.append(tw.get("level") or "safe")
        kinds += [k for k in tw.get("tags", ()) if k in CHIPS and k not in ("common", "uncommon")]
        if tw.get("oneshot"):
            kinds.append("oneshot")
        if tw.get("reboot") and not tw.get("oneshot"):
            kinds.append("reboot")
        if extra_chip:
            kinds.append(extra_chip)
        for k in kinds:
            chip(chips, k, CARD).pack(side="left", padx=(0, px(5)))
        self.applied_chip = chip(chips, "applied", CARD)
        self.more = tk.Label(row, text="Details", bg=CARD, fg=ACCENT, font=app.f_small, cursor="hand2")
        self.more.pack(side="right")
        self.more.bind("<Button-1>", lambda e: show_details(app, tw))
        self.desc = tk.Label(body, text=tw["desc"], bg=CARD, fg=MUTED, font=app.f_body, anchor="w", justify="left")
        self.desc.pack(fill="x", pady=(px(3), 0))
        widgets = [right, body, row, self.title, chips, self.desc, self.more]
        if tw.get("level") == "experimental" and tw.get("note"):
            self.note = tk.Label(body, text="\u24D8  " + tw["note"], bg=CARD, fg="#b9a3e8", font=app.f_small,
                                 anchor="w", justify="left")
            self.note.pack(fill="x", pady=(px(4), 0))
            widgets.append(self.note)
        notes = ([f"Not supported on this PC: {reason}"] if not ok_c else []) + list(soft) + \
                ([tw["warn"]] if tw.get("warn") else [])
        if notes:
            self.warn = tk.Label(body, text="\n".join("\u26A0  " + n for n in notes), bg=CARD,
                                 fg=BAD if not ok_c else WARN, font=app.f_small, anchor="w", justify="left")
            self.warn.pack(fill="x", pady=(px(4), 0))
            widgets.append(self.warn)
        self.track(*widgets)
        self.bind("<Configure>", self._wrap)
        for w in (self, body, row, self.title, self.desc, chips):
            w.bind("<Button-1>", lambda e: self.toggle.click())
            if w is not self:
                w.configure(cursor="hand2" if not disabled else "arrow")
        self.sel = 1.0 if self.toggle.value else 0.0
        self._paint()
        self._paint_strip()
        self.set_applied(tw["id"] in app.applied)

    def _wrap(self, e):
        wl = max(px(240), e.width - px(110))
        self.desc.configure(wraplength=wl)
        if hasattr(self, "warn"):
            self.warn.configure(wraplength=wl)
        if hasattr(self, "note"):
            self.note.configure(wraplength=wl)

    def refresh_compat(self):
        """Called once the hardware scan finishes: switches off cards whose requirements turned out unmet."""
        if self.disabled or compat(self.tw)[0]:
            return
        self.disabled = True
        self.toggle.disabled = True
        self.toggle._draw()
        if self.tw["id"] in self.app.selected:
            self.app.set_selected(self.tw["id"], False)

    def _paint_strip(self):
        self.strip.configure(bg=lerp_color(CARD, ACCENT, self.sel))

    def set_value(self, v, animate=True):
        if self.toggle.value != v:
            self.toggle.set(v, animate)
        start, target = self.sel, (1.0 if v else 0.0)

        def step(e):
            self.sel = start + (target - start) * e
            self._paint()
            self._paint_strip()
        if animate:
            self.app.ticker.animate(("sel", id(self)), 0.25, step)
        else:
            step(1.0)

    def set_applied(self, on):
        if self.tw.get("oneshot") or on == getattr(self, "_applied_shown", False):
            return
        self._applied_shown = on
        if on:
            self.applied_chip.pack(side="left", padx=(0, px(5)))
        else:
            self.applied_chip.pack_forget()


class Page(tk.Frame if tk else object):
    def __init__(self, parent, app, title, subtitle):
        super().__init__(parent, bg=BG)
        self.app = app
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=px(34), pady=(px(26), px(14)))
        self.head = head
        left = tk.Frame(head, bg=BG)
        left.pack(side="left", fill="x", expand=True)
        self.title_lbl = tk.Label(left, text=title, bg=BG, fg=TEXT, font=app.f_title, anchor="w")
        self.title_lbl.pack(fill="x")
        self.sub_lbl = tk.Label(left, text=subtitle, bg=BG, fg=MUTED, font=app.f_body, anchor="w", justify="left")
        self.sub_lbl.pack(fill="x", pady=(px(2), 0))
        left.bind("<Configure>", lambda e: self.sub_lbl.configure(wraplength=max(px(300), e.width - px(10))))
        self.head_right = tk.Frame(head, bg=BG)
        self.head_right.pack(side="right", anchor="s")

    def on_show(self):
        pass

    def on_status(self, st):
        pass

    def on_selection(self):
        pass


class CategoryPage(Page):
    def __init__(self, parent, app, cat):
        title, sub = CATS[cat]
        super().__init__(parent, app, title, sub)
        self.cat = cat
        self.ids = [t for t in ORDER if TWEAKS[t]["cat"] == cat]
        self.counter = tk.Label(self.head_right, text="", bg=BG, fg=MUTED, font=app.f_small)
        self.counter.pack(side="left", padx=(0, px(12)))
        Btn(self.head_right, app, "Select all", lambda: self._all(True), kind="ghost", height=32).pack(side="left")
        Btn(self.head_right, app, "Clear", lambda: self._all(False), kind="ghost", height=32).pack(side="left",
                                                                                                    padx=(px(8), 0))
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(0, px(16)))
        if cat == "fortnite":
            self._banner()
        for tid in self.ids:
            card = TweakCard(self.area.inner, app, TWEAKS[tid])
            card.pack(fill="x", pady=(0, px(8)), padx=(0, px(10)))
            app.register_card(tid, card)
        self.on_selection()

    def _banner(self):
        p = self.app.fortnite
        f = tk.Frame(self.area.inner, bg=ACCENT_DEEP if p else "#2a2414")
        f.pack(fill="x", pady=(0, px(10)), padx=(0, px(10)))
        icon = "\uE73E" if p else "\uE7BA"
        tk.Label(f, text=icon, font=self.app.f_icon, bg=f["bg"], fg=ACCENT if p else WARN).pack(side="left",
                                                                                                  padx=px(14),
                                                                                                  pady=px(10))
        txt = (f"Fortnite found: {p}" if p else
               "Fortnite was not found. Path-based tweaks (GPU preference, fullscreen optimizations) will be skipped.")
        tk.Label(f, text=txt, font=self.app.f_small, bg=f["bg"], fg=TEXT, anchor="w", justify="left",
                 wraplength=px(700)).pack(side="left", fill="x", pady=px(10))

    def _all(self, v):
        for tid in self.ids:
            self.app.set_selected(tid, v)

    def on_selection(self):
        n = sum(1 for t in self.ids if t in self.app.selected)
        self.counter.configure(text=f"{n} of {len(self.ids)} selected", fg=ACCENT if n else MUTED)


class StartupPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Startup Apps",
                         "Everything that launches with Windows. Toggle the ones you want disabled - this uses the same "
                         "switch as Task Manager's Startup tab, so nothing is deleted.")
        self.counter = tk.Label(self.head_right, text="", bg=BG, fg=MUTED, font=app.f_small)
        self.counter.pack(side="left", padx=(0, px(12)))
        Btn(self.head_right, app, "Refresh", self.refresh, kind="ghost", height=32, icon="\uE72C").pack(side="left")
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(0, px(16)))
        self.cards = []
        self.ids = []
        self.placeholder = None
        self.refresh()

    def refresh(self):
        for c in self.cards:
            self.app.unregister_card(c.tw["id"], c)
            c.destroy()
        if self.placeholder is not None:
            self.placeholder.destroy()
            self.placeholder = None
        self.cards, self.ids = [], []
        items = list_startup()
        if not items:
            self.placeholder = tk.Label(self.area.inner, text="No startup entries found.", bg=BG, fg=MUTED,
                                        font=self.app.f_body)
            self.placeholder.pack(pady=px(30))
        for it in items:
            tw = make_startup_tweak(it["id"])
            tw = dict(tw, desc=it["cmd"] or tw["desc"])
            applied = it["id"] in self.app.applied
            disabled = (not it["enabled"]) and not applied
            card = TweakCard(self.area.inner, self.app, tw, disabled=disabled,
                             extra_chip="disabled" if disabled else None)
            card.pack(fill="x", pady=(0, px(8)), padx=(0, px(10)))
            self.app.register_card(it["id"], card)
            self.cards.append(card)
            if not disabled:
                self.ids.append(it["id"])
        self.area.to_top()
        self.on_selection()

    def on_selection(self):
        n = sum(1 for t in self.ids if t in self.app.selected)
        self.counter.configure(text=f"{n} selected to disable", fg=ACCENT if n else MUTED)


class StatTile(tk.Frame if tk else object):
    def __init__(self, parent, app, caption, kind=None):
        super().__init__(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        self.app = app
        tk.Label(self, text=caption, bg=CARD, fg=DIM, font=app.f_chip, anchor="w").pack(fill="x", padx=px(16),
                                                                                         pady=(px(14), 0))
        self.value = tk.Label(self, text="\u2014", bg=CARD, fg=TEXT, font=app.f_big, anchor="w")
        self.value.pack(fill="x", padx=px(16))
        self.sub = tk.Label(self, text="", bg=CARD, fg=MUTED, font=app.f_small, anchor="w")
        self.sub.pack(fill="x", padx=px(16), pady=(0, px(6)))
        self.kind = kind
        self.cv = tk.Canvas(self, bg=CARD, height=px(34), highlightthickness=0, bd=0)
        self.cv.pack(fill="x", padx=px(16), pady=(0, px(14)))
        self.num = None
        self.bar_v = 0.0
        self.hist = []
        self.cv.bind("<Configure>", lambda e: self.redraw())

    def set_number(self, v, fmt="{:.0f}"):
        start = self.num if self.num is not None else v
        self.num = v

        def step(e):
            self.value.configure(text=fmt.format(start + (v - start) * e))
        self.app.ticker.animate(("num", id(self)), 0.7, step)

    def set_bar(self, frac):
        start = self.bar_v

        def step(e):
            self.bar_v = start + (frac - start) * e
            self.redraw()
        self.app.ticker.animate(("bar", id(self)), 0.6, step)

    def push(self, v):
        self.hist = (self.hist + [v])[-40:]
        self.redraw()

    def redraw(self):
        c = self.cv
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 10:
            return
        if self.kind == "bar":
            y = h / 2
            round_rect(c, 0, y - px(4), w, y + px(4), px(4), fill=TRACK_OFF, outline="")
            fw = max(px(8), w * self.bar_v)
            col = ACCENT if self.bar_v < 0.75 else (WARN if self.bar_v < 0.9 else BAD)
            round_rect(c, 0, y - px(4), fw, y + px(4), px(4), fill=col, outline="")
        elif self.kind == "spark" and len(self.hist) > 1:
            n = 40
            step = w / (n - 1)
            off = n - len(self.hist)
            pts = []
            for i, v in enumerate(self.hist):
                pts += [(off + i) * step, h - 2 - (h - 4) * v / 100.0]
            c.create_polygon([pts[0], h] + pts + [pts[-2], h], fill=ACCENT_DEEP, outline="")
            c.create_line(pts, fill=ACCENT, width=max(1, px(2)), smooth=True)
        elif self.kind == "dots":
            for i in range(24):
                x = i * (w / 24) + px(3)
                c.create_oval(x, h / 2 - px(2), x + px(4), h / 2 + px(2),
                              fill=ACCENT if i < int(self.bar_v * 24) else TRACK_OFF, outline="")


class DashboardPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Dashboard", "Your PC at a glance.")
        self.head.pack_forget()
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(px(26), px(16)))
        inner = self.area.inner
        # hero
        self.hero = tk.Canvas(inner, bg=BG, height=px(178), highlightthickness=0, bd=0)
        self.hero.pack(fill="x", padx=(0, px(10)))
        self.b_rec = Btn(self.hero, app, "Select recommended", self._select_rec, kind="primary", bg=CARD, icon="\uE735")
        self.b_go = Btn(self.hero, app, "Review & apply", lambda: app.show("apply"), kind="ghost", bg=CARD,
                        icon="\uE72A")
        self.hero.bind("<Configure>", self._draw_hero)
        # profiles
        pc = tk.Frame(inner, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        pc.pack(fill="x", pady=(px(14), 0), padx=(0, px(10)))
        tk.Label(pc, text="OPTIMIZATION PROFILES", bg=CARD, fg=DIM, font=app.f_chip, anchor="w").pack(
            fill="x", padx=px(16), pady=(px(14), px(8)))
        prow = tk.Frame(pc, bg=CARD)
        prow.pack(fill="x", padx=px(16))
        self.pdesc = tk.Label(pc, text="A profile selects only the tweaks this PC supports (never experimental ones) "
                                       "and opens the review list - nothing changes until you press Apply.",
                              bg=CARD, fg=MUTED, font=app.f_small, anchor="w", justify="left")
        for key, (pname, pdesc, _) in PROFILES.items():
            b = Btn(prow, app, pname, lambda k=key: app.apply_profile(k), kind="ghost", bg=CARD, height=32)
            b.pack(side="left", padx=(0, px(8)))
            b.bind("<Enter>", lambda e, d=pdesc: self.pdesc.configure(text=d, fg=TEXT), add="+")
        self.pdesc.pack(fill="x", padx=px(16), pady=(px(8), px(4)))
        pc.bind("<Configure>", lambda e: self.pdesc.configure(wraplength=max(px(300), e.width - px(40))))
        brow = tk.Frame(pc, bg=CARD)
        brow.pack(fill="x", padx=px(16), pady=(0, px(14)))
        Btn(brow, app, "Save selection as Custom", app.save_custom, kind="ghost", bg=CARD, height=28).pack(side="left")
        Btn(brow, app, "Run deep analysis", lambda: app.show("system"), kind="ghost", bg=CARD, height=28).pack(
            side="left", padx=(px(8), 0))
        # tiles
        row = tk.Frame(inner, bg=BG)
        row.pack(fill="x", pady=(px(14), 0), padx=(0, px(10)))
        self.t_proc = StatTile(row, app, "PROCESSES", "dots")
        self.t_cpu = StatTile(row, app, "CPU LOAD", "spark")
        self.t_mem = StatTile(row, app, "MEMORY", "bar")
        self.t_up = StatTile(row, app, "UPTIME", None)
        for i, t in enumerate((self.t_proc, self.t_cpu, self.t_mem, self.t_up)):
            row.grid_columnconfigure(i, weight=1, uniform="tiles")
            t.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else px(10), 0))
        # system info
        sysc = tk.Frame(inner, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        sysc.pack(fill="x", pady=(px(14), 0), padx=(0, px(10)))
        tk.Label(sysc, text="SYSTEM", bg=CARD, fg=DIM, font=app.f_chip, anchor="w").grid(
            row=0, column=0, sticky="w", padx=px(16), pady=(px(14), px(6)))
        si = app.sysinfo
        rows = [("Processor", f"{si['cpu']}  \u00b7  {si['threads']} threads"), ("Graphics", si["gpu"]),
                ("Windows", si["os"]), ("Memory", fmt_bytes(si["ram"]) + " installed"),
                ("Fortnite", app.fortnite or "Not found"), ("Status", "Starting\u2026"),
                ("Optimizations", "")]
        self.sys_vals = {}
        for i, (k, v) in enumerate(rows, start=1):
            tk.Label(sysc, text=k, bg=CARD, fg=MUTED, font=app.f_body, anchor="w").grid(
                row=i, column=0, sticky="w", padx=(px(16), px(20)), pady=px(3))
            lv = tk.Label(sysc, text=v, bg=CARD, fg=TEXT, font=app.f_body, anchor="w", justify="left")
            lv.grid(row=i, column=1, sticky="w", pady=px(3))
            self.sys_vals[k] = lv
        tk.Frame(sysc, bg=CARD, height=px(12)).grid(row=len(rows) + 1, column=0)
        sysc.grid_columnconfigure(1, weight=1)
        self.proc_base = None
        self.update_counts()

    def _draw_hero(self, e=None):
        c = self.hero
        c.delete("deco")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 50:
            return
        round_rect(c, 1, 1, w - 1, h - 1, px(14), fill=CARD, outline=BORDER, tags="deco")
        # big faint bolts on the right
        draw_bolt(c, w - px(210), px(10), px(110), h - px(20), "#0f2733")
        draw_bolt(c, w - px(120), px(48), px(58), h - px(90), "#0e2230")
        c.addtag_all("deco")
        c.create_text(px(30), px(30), text="Ready to drop in?", font=self.app.f_hero, fill=TEXT, anchor="nw",
                      tags="deco")
        c.create_text(px(30), px(72), text="Pick optimizations section by section, then apply them all at once. "
                                           "Every change is backed up and can be undone from Restore.",
                      font=self.app.f_body, fill=MUTED, anchor="nw", width=w - px(300), tags="deco")
        c.create_window(px(30), h - px(26), window=self.b_rec, anchor="sw", tags="deco")
        c.create_window(px(30) + self.b_rec.W + px(10), h - px(26), window=self.b_go, anchor="sw", tags="deco")

    def _select_rec(self):
        n = 0
        for tid in ORDER:
            if TWEAKS[tid].get("rec") and tid not in self.app.selected and compat(TWEAKS[tid])[0] \
                    and TWEAKS[tid]["cat"] != "tools":
                self.app.set_selected(tid, True)
                n += 1
        total = sum(1 for t in ORDER if TWEAKS[t].get("rec"))
        self.app.toast(f"{total} recommended optimizations selected" + (f" ({n} new)" if n else ""), "ok")

    def on_stats(self, s):
        if self.proc_base is None:
            self.proc_base = s["procs"]
        self.t_proc.set_number(s["procs"])
        d = s["procs"] - self.proc_base
        self.t_proc.sub.configure(text=f"{self.proc_base} when the app opened" + (f"  ({d:+d})" if d else ""))
        self.t_proc.set_bar(min(1.0, s["procs"] / 300.0))
        self.t_cpu.set_number(s["cpu"], "{:.0f}%")
        self.t_cpu.sub.configure(text="last 60 seconds")
        self.t_cpu.push(s["cpu"])
        self.t_mem.set_number(s["mem_pct"], "{:.0f}%")
        self.t_mem.sub.configure(text=f"{fmt_bytes(s['mem_used'])} of {fmt_bytes(s['mem_total'])}")
        self.t_mem.set_bar(s["mem_pct"] / 100.0)
        self.t_up.value.configure(text=fmt_uptime(s["uptime"]))
        self.t_up.sub.configure(text="since last restart")
        self.t_up.cv.configure(height=1)

    def on_status(self, st):
        if st:
            self.sys_vals["Status"].configure(
                text=f"Running (v{st['version']})" + ("" if st.get("admin") else "  \u2014  NOT ADMIN"),
                fg=OK if st.get("admin") else WARN)
        else:
            self.sys_vals["Status"].configure(text="Not ready", fg=BAD)
        self.update_counts()

    def update_counts(self):
        self.sys_vals["Optimizations"].configure(
            text=f"{len(self.app.applied)} applied  \u00b7  {len(self.app.selected)} selected")

    def on_selection(self):
        self.update_counts()


class JobPanel(tk.Frame if tk else object):
    def __init__(self, parent, app, lines=9):
        super().__init__(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        self.app = app
        top = tk.Frame(self, bg=CARD)
        top.pack(fill="x", padx=px(16), pady=(px(14), px(8)))
        self.status = tk.Label(top, text="Idle", bg=CARD, fg=MUTED, font=app.f_card, anchor="w")
        self.status.pack(side="left")
        self.pct = tk.Label(top, text="", bg=CARD, fg=ACCENT, font=app.f_card, anchor="e")
        self.pct.pack(side="right")
        self.cv = tk.Canvas(self, bg=CARD, height=px(10), highlightthickness=0, bd=0)
        self.cv.pack(fill="x", padx=px(16))
        self.cv.bind("<Configure>", lambda e: self._draw())
        self.frac = 0.0
        self.shimmer = -1.0
        self.running = False
        box = tk.Frame(self, bg="#0a1018", highlightthickness=1, highlightbackground=BORDER)
        box.pack(fill="both", expand=True, padx=px(16), pady=(px(12), px(16)))
        self.text = tk.Text(box, height=lines, bg="#0a1018", fg=MUTED, font=app.f_mono, bd=0, relief="flat",
                            highlightthickness=0, padx=px(10), pady=px(8), wrap="word", insertbackground=BG,
                            selectbackground=ACCENT_DEEP, state="disabled", cursor="arrow")
        self.text.pack(fill="both", expand=True)
        for tag, col in (("info", MUTED), ("ok", OK), ("warn", WARN), ("err", BAD), ("time", DIM)):
            self.text.tag_configure(tag, foreground=col)

    def _draw(self):
        c = self.cv
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 10:
            return
        round_rect(c, 0, 0, w, h, h / 2, fill=TRACK_OFF, outline="")
        fw = w * self.frac
        if fw > 2:
            round_rect(c, 0, 0, max(h, fw), h, h / 2, fill=ACCENT, outline="")
            if self.running and self.shimmer >= 0:
                sx = -px(80) + (fw + px(80)) * self.shimmer
                x1, x2 = max(0, sx), min(fw, sx + px(80))
                if x2 > x1:
                    c.create_rectangle(x1, px(2), x2, h - px(2), fill=ACCENT_H, outline="", stipple="gray50")

    def set_progress(self, frac):
        start = self.frac
        frac = max(0.0, min(1.0, frac))

        def step(e):
            self.frac = start + (frac - start) * e
            self._draw()
        self.app.ticker.animate(("prog", id(self)), 0.45, step)

    def set_running(self, on):
        if on == self.running:
            return
        self.running = on
        if on:
            self._loop()

    def _loop(self):
        if not self.running:
            self.shimmer = -1
            self._draw()
            return

        def step(e):
            self.shimmer = e
            self._draw()
        self.app.ticker.animate(("shim", id(self)), 1.4, step, ease=ease_in_out, done=self._loop)

    def add_logs(self, logs):
        if not logs:
            return
        self.text.configure(state="normal")
        for seq, ts, lvl, msg in logs:
            self.text.insert("end", time.strftime("%H:%M:%S  ", time.localtime(ts)), "time")
            self.text.insert("end", msg + "\n", lvl if lvl in ("info", "ok", "warn", "err") else "info")
        n = int(self.text.index("end-1c").split(".")[0])
        if n > 800:
            self.text.delete("1.0", f"{n - 800}.0")
        self.text.configure(state="disabled")
        self.text.see("end")

    def show_job(self, job):
        if not job:
            return
        total = max(1, job["total"])
        if job["state"] == "running":
            self.set_running(True)
            verb = "Applying" if job["kind"] == "apply" else "Reverting"
            self.status.configure(text=f"{verb} {job['done']}/{job['total']}  \u2014  {job['current']}", fg=TEXT)
            self.pct.configure(text=f"{int(job['done'] / total * 100)}%")
            self.set_progress(max(0.03, job["done"] / total))
        else:
            self.set_running(False)
            col = OK if not job["failed"] else WARN
            self.status.configure(text=f"Finished: {job['ok']} done \u00b7 {job['skipped']} skipped \u00b7 "
                                       f"{job['failed']} failed", fg=col)
            self.pct.configure(text="100%")
            self.set_progress(1.0)


class ApplyPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Apply",
                         "Review your selection and apply everything in one go. The work keeps running in the background, "
                         "so you can close this window at any time.")
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=px(34), pady=(0, px(20)))
        top = tk.Frame(body, bg=BG)
        top.pack(fill="x")
        top.grid_columnconfigure(0, weight=3)
        top.grid_columnconfigure(1, weight=2)
        # selected list
        lc = tk.Frame(top, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        lc.grid(row=0, column=0, sticky="nsew")
        lh = tk.Frame(lc, bg=CARD)
        lh.pack(fill="x", padx=px(16), pady=(px(14), px(6)))
        self.sel_title = tk.Label(lh, text="SELECTED", bg=CARD, fg=DIM, font=app.f_chip, anchor="w")
        self.sel_title.pack(side="left")
        holder = tk.Frame(lc, bg=CARD, height=px(230))
        holder.pack(fill="both", expand=True, padx=(px(16), px(8)), pady=(0, px(12)))
        holder.pack_propagate(False)
        self.list = ScrollArea(holder, app, bg=CARD)
        self.list.pack(fill="both", expand=True)
        # options
        oc = tk.Frame(top, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
        oc.grid(row=0, column=1, sticky="nsew", padx=(px(12), 0))
        tk.Label(oc, text="OPTIONS", bg=CARD, fg=DIM, font=app.f_chip, anchor="w").pack(fill="x", padx=px(16),
                                                                                       pady=(px(14), px(8)))
        r = tk.Frame(oc, bg=CARD)
        r.pack(fill="x", padx=px(16))
        self.rp = Toggle(r, app, value=app.ui_prefs.get("restore_point", True), bg=CARD,
                         command=lambda v: app.set_pref("restore_point", v))
        self.rp.pack(side="right")
        tk.Label(r, text="Create a System Restore point first", bg=CARD, fg=TEXT, font=app.f_body,
                 anchor="w").pack(side="left")
        self.summary = tk.Label(oc, text="", bg=CARD, fg=MUTED, font=app.f_small, anchor="w", justify="left")
        self.summary.pack(fill="x", padx=px(16), pady=(px(12), 0))
        oc.bind("<Configure>", lambda e: self.summary.configure(wraplength=max(px(200), e.width - px(40))))
        bb = tk.Frame(oc, bg=CARD)
        bb.pack(fill="x", side="bottom", padx=px(16), pady=px(16))
        self.apply_btn = Btn(bb, app, "Apply optimizations", self._apply, kind="primary", bg=CARD, height=42,
                             icon="\uE945")
        self.apply_btn.min_w = self.apply_btn.W
        self.apply_btn.pack(side="left")
        Btn(bb, app, "Clear", self._clear, kind="ghost", bg=CARD, height=42).pack(side="left", padx=(px(8), 0))
        # restart banner (hidden until needed)
        self.banner = tk.Frame(body, bg="#2b2414", highlightthickness=1, highlightbackground="#4a3d1a")
        tk.Label(self.banner, text="\uE7E8", font=app.f_icon, bg="#2b2414", fg=WARN).pack(side="left", padx=px(16),
                                                                                           pady=px(12))
        tk.Label(self.banner, text="Restart your PC to finish applying these optimizations.", bg="#2b2414", fg=TEXT,
                 font=app.f_card).pack(side="left")
        Btn(self.banner, app, "Later", self._hide_banner, kind="ghost", bg="#2b2414", height=34).pack(
            side="right", padx=(px(8), px(14)))
        Btn(self.banner, app, "Restart now", app.restart_pc, kind="primary", bg="#2b2414", height=34).pack(side="right")
        self.job = JobPanel(body, app)
        self.job.pack(fill="both", expand=True, pady=(px(14), 0))
        self._dirty = True
        self.on_selection()

    def _hide_banner(self):
        self.banner.pack_forget()

    def show_banner(self):
        if not self.banner.winfo_ismapped():
            self.banner.pack(fill="x", pady=(px(14), 0), before=self.job)

    def _clear(self):
        for tid in list(self.app.selected):
            self.app.set_selected(tid, False)

    def _apply(self):
        ids = sorted(self.app.selected, key=order_key)
        if not ids:
            self.app.toast("Select at least one optimization first.", "warn")
            return
        if not self.app.engine_online:
            self.app.toast("Still starting up, try again in a second.", "err")
            return
        self.apply_btn.set_enabled(False)

        def done(res):
            self.apply_btn.set_enabled(True)
            if res and res.get("ok"):
                self.app.toast(f"Applying {len(ids)} optimizations\u2026", "info")
                self.app.clear_selection()
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("apply", done, ids=ids, restore_point=self.rp.value)

    def on_show(self):
        if self._dirty:
            self._rebuild()

    def on_selection(self):
        self._dirty = True
        if self.app.current == "apply" and not getattr(self, "_rb_job", None):
            def later():
                self._rb_job = None
                if self._dirty:
                    self._rebuild()
            self._rb_job = self.after(40, later)  # debounced: "Select all" fires many changes at once
        n = len(self.app.selected)
        reboot = sum(1 for t in self.app.selected if (get_tweak(t) or {}).get("reboot"))
        self.sel_title.configure(text=f"SELECTED  \u00b7  {n}")
        sel = [get_tweak(t) for t in self.app.selected if get_tweak(t)]
        notes = []
        bad = [t["title"] for t in sel if not compat(t)[0]]
        if bad:
            notes.append(f"\u26A0 {len(bad)} not supported on this PC - they will be skipped.")
        adv = sum(1 for t in sel if t.get("level") == "advanced")
        exp = sum(1 for t in sel if t.get("level") == "experimental")
        if adv or exp:
            notes.append(f"\u26A0 {adv} advanced / {exp} experimental - click their names to read the trade-offs.")
        for t in sel:
            g = t.get("group")
            if g:
                other = [o for o in self.app.applied if o != t["id"] and (get_tweak(o) or {}).get("group") == g]
                if other:
                    notes.append(f"\u26A0 '{t['title']}' needs '{get_tweak(other[0])['title']}' reverted first "
                                 "(Restore page).")
        if not is_admin() and any(needs_admin(t) for t in sel):
            notes.append("\u26A0 Windows will ask for administrator permission when you press Apply - the "
                         "admin part runs in a short hidden helper that closes when it's done.")
        self.summary.configure(text=(f"{n} item(s) will be applied. {reboot} of them need a restart to take effect.\n"
                                     "Originals are saved so you can revert any of them later. Click any name to "
                                     "see exactly what it changes.\n" + "\n".join(notes))
                               if n else "Nothing selected yet. Pick a profile on the Dashboard or optimizations "
                                         "from the sections on the left.")
        self.apply_btn.set_text(f"Apply {n} optimization{'s' if n != 1 else ''}" if n else "Apply optimizations")

    def _rebuild(self):
        self._dirty = False
        for w in self.list.inner.winfo_children():
            w.destroy()
        ids = sorted(self.app.selected, key=order_key)
        if not ids:
            tk.Label(self.list.inner, text="Your selection is empty.", bg=CARD, fg=DIM, font=self.app.f_body,
                     anchor="w").pack(fill="x", pady=px(6))
        last_cat = None
        for tid in ids:
            tw = get_tweak(tid)
            if not tw:
                continue
            cat = tw["cat"]
            if cat != last_cat:
                name = cat_name(cat)
                tk.Label(self.list.inner, text=name.upper(), bg=CARD, fg=ACCENT, font=self.app.f_chip,
                         anchor="w").pack(fill="x", pady=(px(8) if last_cat else 0, px(2)))
                last_cat = cat
            row = tk.Frame(self.list.inner, bg=CARD)
            row.pack(fill="x")
            x = tk.Label(row, text="\uE711", font=self.app.f_icon_s, bg=CARD, fg=DIM, cursor="hand2")
            x.pack(side="right", padx=(0, px(8)))
            x.bind("<Button-1>", lambda e, t=tid: self.app.set_selected(t, False))
            x.bind("<Enter>", lambda e, w=x: w.configure(fg=BAD))
            x.bind("<Leave>", lambda e, w=x: w.configure(fg=DIM))
            if tw.get("reboot") and not tw.get("oneshot"):
                tk.Label(row, text="restart", bg=CARD, fg=WARN, font=self.app.f_small).pack(side="right",
                                                                                            padx=(px(6), px(6)))
            lvl = tw.get("level") or "safe"
            if lvl != "safe":
                tk.Label(row, text=lvl, bg=CARD, fg=WARN if lvl == "advanced" else "#c4a5fc",
                         font=self.app.f_small).pack(side="right", padx=(px(6), px(2)))
            lt = tk.Label(row, text=tw["title"], bg=CARD, fg=TEXT if compat(tw)[0] else DIM, font=self.app.f_body,
                          anchor="w", cursor="hand2")
            lt.pack(side="left", fill="x", expand=True)
            lt.bind("<Button-1>", lambda e, t=tw: show_details(self.app, t))
            lt.bind("<Enter>", lambda e, w=lt: w.configure(fg=ACCENT))
            lt.bind("<Leave>", lambda e, w=lt, c=TEXT if compat(tw)[0] else DIM: w.configure(fg=c))
        self.list.to_top()


class RestorePage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Restore",
                         "Every applied optimization saved the original setting first. Revert one, or everything.")
        Btn(self.head_right, app, "Verify applied", self._verify, kind="ghost", height=34).pack(side="left",
                                                                                              padx=(0, px(8)))
        Btn(self.head_right, app, "Export backup", lambda: export_backup(app), kind="ghost", height=34).pack(
            side="left", padx=(0, px(8)))
        self.rev_all = Btn(self.head_right, app, "Revert everything", self._revert_all, kind="danger", height=34,
                           icon="\uE777")
        self.rev_all.pack(side="left")
        self.vstat = {}
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=px(34), pady=(0, px(20)))
        self.area = ScrollArea(body, app)
        self.area.pack(fill="both", expand=True)
        self.job = JobPanel(body, app, lines=6)
        self.job.pack(fill="x", pady=(px(14), 0))
        self._sig = None
        self.rebuild()

    def rebuild(self):
        applied = self.app.applied
        sig = tuple(sorted(applied))
        if sig == self._sig:
            return
        self._sig = sig
        for w in self.area.inner.winfo_children():
            w.destroy()
        ids = sorted(applied, key=order_key)
        self.rev_all.set_enabled(bool(ids))
        if not ids:
            f = tk.Frame(self.area.inner, bg=BG)
            f.pack(fill="x", pady=px(40))
            tk.Label(f, text="\uE777", font=(self.app.icon_family, 28), bg=BG, fg=DIM).pack()
            tk.Label(f, text="Nothing to restore - no optimizations are applied.", bg=BG, fg=MUTED,
                     font=self.app.f_body).pack(pady=(px(10), 0))
            return
        for tid in ids:
            tw = get_tweak(tid)
            if not tw:
                continue
            card = HoverCard(self.area.inner, self.app)
            card.pack(fill="x", pady=(0, px(8)), padx=(0, px(10)))
            b = Btn(card, self.app, "Revert", lambda t=tid: self._revert([t]), kind="ghost", bg=CARD, height=32)
            b.pack(side="right", padx=px(14))
            info = tk.Frame(card, bg=CARD)
            info.pack(side="left", fill="x", expand=True, padx=px(16), pady=px(11))
            t1 = tk.Label(info, text=tw["title"], bg=CARD, fg=TEXT, font=self.app.f_card, anchor="w")
            t1.pack(fill="x")
            when = time.strftime("%d %b %Y, %H:%M", time.localtime(applied[tid]))
            t2 = tk.Label(info, text=f"{cat_name(tw['cat'])}  \u00b7  applied {when}", bg=CARD,
                          fg=MUTED, font=self.app.f_small, anchor="w")
            t2.pack(fill="x")
            vs = self.vstat.get(tid)
            if vs:
                t3 = tk.Label(info, text={"active": "\u2714 verified: active", "partial": "\u26A0 partially active - "
                                          "something changed it back", "inactive": "\u2716 no longer active - revert "
                                          "and apply again", "unchecked": "\u2013 not checkable automatically"}[vs],
                              bg=CARD, fg={"active": OK, "partial": WARN, "inactive": BAD, "unchecked": DIM}[vs],
                              font=self.app.f_small, anchor="w")
                t3.pack(fill="x")
                card.track(t3)
            card.track(info, t1, t2)
            card._buttons = [b]
            orig = card._paint

            def paint(card=card, b=b, orig=orig):
                orig()
                b.configure(bg=lerp_color(CARD, CARD_H, card.h))
            card._paint = paint
        self.area.to_top()

    def _revert(self, ids):
        if not self.app.engine_online:
            self.app.toast("Still starting up, try again in a second.", "err")
            return

        def done(res):
            if res and res.get("ok"):
                self.app.toast(f"Reverting {len(ids)} item(s)\u2026", "info")
            else:
                self.app.toast((res or {}).get("error", "Something went wrong."), "err")
        self.app.link.call_async("revert", done, ids=ids)

    def _verify(self):
        ids = list(self.app.applied)
        if not ids:
            self.app.toast("Nothing is applied.", "info")
            return
        self.app.toast("Re-reading the live settings\u2026", "info")

        def work():
            return {t: verify_tweak(get_tweak(t))[0] for t in ids if get_tweak(t)}

        def done(res):
            if isinstance(res, Exception):
                self.app.toast(f"Verify failed: {res}", "err")
                return
            self.vstat = res
            self._sig = None
            self.rebuild()
            bad = sum(1 for v in res.values() if v in ("partial", "inactive"))
            self.app.toast(f"{len(res)} checked: " + (f"{bad} changed back since applying." if bad else
                                                      "everything checkable is still active."),
                           "warn" if bad else "ok", 5)
        self.app.bg(work, done)

    def _revert_all(self):
        ids = sorted(self.app.applied, key=order_key, reverse=True)
        if ids and messagebox.askyesno(APP_NAME, f"Revert all {len(ids)} applied optimizations to their original "
                                                 f"settings?", parent=self.app.root):
            self._revert(ids)

    def on_show(self):
        self.rebuild()

    def on_status(self, st):
        if self.winfo_ismapped():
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

    def __init__(self, parent, app):
        super().__init__(parent, app, "Live Booster",
                         "Real-time boosts that run in the background. These apply instantly - no restart needed - "
                         "and keep working after you close this window.")
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(0, px(16)))
        inner = self.area.inner
        self.toggles, self.infos = {}, {}
        for key, title, desc in self.FEATURES:
            self._card(inner, key, title, desc)
        tk.Label(inner, text="QUICK ACTIONS", bg=BG, fg=DIM, font=app.f_chip, anchor="w").pack(
            fill="x", pady=(px(16), px(8)))
        acts = tk.Frame(inner, bg=BG)
        acts.pack(fill="x")
        Btn(acts, app, "Launch Fortnite", self._launch, kind="primary", icon="\uE768").pack(side="left")
        Btn(acts, app, "Free standby RAM", lambda: self._action("purge_standby", "Standby memory released"),
            kind="ghost", icon="\uE9D9").pack(side="left", padx=(px(8), 0))
        Btn(acts, app, "Flush DNS", lambda: self._action("flush_dns", "DNS cache flushed"), kind="ghost",
            icon="\uE774").pack(side="left", padx=(px(8), 0))

    def _card(self, parent, key, title, desc):
        card = HoverCard(parent, self.app)
        card.pack(fill="x", pady=(0, px(8)), padx=(0, px(10)))
        right = tk.Frame(card, bg=CARD)
        right.pack(side="right", fill="y", padx=(0, px(16)))
        tg = Toggle(right, self.app, value=False, command=lambda v, k=key: self._set(k, v))
        tg.pack(expand=True)
        card._toggles.append(tg)
        body = tk.Frame(card, bg=CARD)
        body.pack(side="left", fill="both", expand=True, padx=px(16), pady=px(12))
        row = tk.Frame(body, bg=CARD)
        row.pack(fill="x")
        t = tk.Label(row, text=title, bg=CARD, fg=TEXT, font=self.app.f_card, anchor="w")
        t.pack(side="left")
        info = tk.Label(row, text="", bg=CARD, fg=ACCENT, font=self.app.f_small, anchor="e")
        info.pack(side="right")
        d = tk.Label(body, text=desc, bg=CARD, fg=MUTED, font=self.app.f_body, anchor="w", justify="left")
        d.pack(fill="x", pady=(px(3), 0))
        card.bind("<Configure>", lambda e: d.configure(wraplength=max(px(240), e.width - px(110))))
        card.track(right, body, row, t, info, d)
        self.toggles[key], self.infos[key] = tg, info

    def _set(self, key, v):
        tg = self.toggles[key]
        if not self.app.engine_online:
            tg.set(not v)
            self.app.toast("Still starting up, try again in a second.", "err")
            return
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
            self.app.toast("Launching Fortnite through the Epic Games Launcher\u2026", "info")
        except OSError:
            self.app.toast("Epic Games Launcher not found.", "err")

    def on_status(self, st):
        if not st or time.time() - getattr(self, "_pending", 0) < 1.5:
            return
        live, li = st.get("live", {}), st.get("live_info", {})
        for k in LIVE_KEYS:
            if self.toggles[k].value != bool(live.get(k)):
                self.toggles[k].set(bool(live.get(k)))
        self.infos["timer"].configure(text=f"current {li.get('timer_ms', 0):.2f} ms")
        fn = li.get("fortnite")
        self.infos["fn_boost"].configure(text="Fortnite running" if fn else "Fortnite not running",
                                         fg=OK if fn else DIM)
        self.infos["bg_deprio"].configure(text=f"{li.get('deprio', 0)} apps lowered" if fn else "", fg=ACCENT)
        self.infos["standby"].configure(text=f"{li.get('purges', 0)} purges this session")
        self.infos["bg_close"].configure(text=f"{li.get('closed', 0)} apps closed" if fn else "", fg=ACCENT)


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


# ============================================================================
#  UI additions: details dialog, search, profiles, system tools
# ============================================================================
def setup_ttk(app):
    st = ttk.Style(app.root)
    try:
        st.theme_use("clam")
    except tk.TclError:
        pass
    st.configure("Dark.Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT, rowheight=px(24),
                 borderwidth=0, font=app.f_body)
    st.configure("Dark.Treeview.Heading", background=SIDEBAR, foreground=MUTED, font=app.f_small, relief="flat",
                 borderwidth=0)
    st.map("Dark.Treeview", background=[("selected", ACCENT_DEEP)], foreground=[("selected", TEXT)])
    st.map("Dark.Treeview.Heading", background=[("active", NAV_HOVER)])
    st.configure("Dark.Vertical.TScrollbar", background=CARD_H, troughcolor=CARD, bordercolor=CARD, arrowcolor=MUTED,
                 lightcolor=CARD_H, darkcolor=CARD_H)


def make_tree(parent, app, cols, widths, height=12):
    """Dark ttk.Treeview with a scrollbar and click-to-sort headers. cols: [(id, title)]."""
    wrap = tk.Frame(parent, bg=CARD, highlightthickness=1, highlightbackground=BORDER)
    tv = ttk.Treeview(wrap, columns=[c for c, _ in cols], show="headings", style="Dark.Treeview", height=height,
                      selectmode="browse")
    sb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview, style="Dark.Vertical.TScrollbar")
    tv.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    tv.pack(side="left", fill="both", expand=True)
    tv._sort = {}
    for (cid, title), w in zip(cols, widths):
        tv.heading(cid, text=title, anchor="w", command=lambda c=cid: tree_sort(tv, c))
        tv.column(cid, width=px(w), anchor="w", stretch=True)
    tv.tag_configure("dim", foreground=DIM)
    tv.tag_configure("warn", foreground=WARN)
    tv.tag_configure("bad", foreground=BAD)
    tv.tag_configure("ok", foreground=OK)
    return wrap, tv


def tree_sort(tv, col):
    rev = not tv._sort.get(col, False)
    tv._sort = {col: rev}

    def key(iid):
        v = tv.set(iid, col)
        num = re.sub(r"[^\d.\-]", "", v.split(" ")[0].replace(",", ""))
        try:
            mult = {"KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12}.get(v.split(" ")[1] if " " in v else "", 1)
            return (0, float(num) * mult)
        except (ValueError, IndexError):
            return (1, v.lower())
    items = sorted(tv.get_children(""), key=key, reverse=rev)
    for i, iid in enumerate(items):
        tv.move(iid, "", i)


def dark_text(parent, app, height=10):
    box = tk.Frame(parent, bg="#0a1018", highlightthickness=1, highlightbackground=BORDER)
    t = tk.Text(box, height=height, bg="#0a1018", fg=TEXT, font=app.f_body, bd=0, relief="flat",
                highlightthickness=0, padx=px(12), pady=px(10), wrap="word", insertbackground=BG,
                selectbackground=ACCENT_DEEP, cursor="arrow")
    sb = ttk.Scrollbar(box, orient="vertical", command=t.yview, style="Dark.Vertical.TScrollbar")
    t.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    t.pack(side="left", fill="both", expand=True)
    for tag, kw in (("h", dict(font=app.f_card, foreground=TEXT, spacing1=px(10), spacing3=px(4))),
                    ("sec", dict(font=app.f_chip, foreground=ACCENT, spacing1=px(14), spacing3=px(4))),
                    ("k", dict(foreground=MUTED)), ("v", dict(foreground=TEXT)), ("dim", dict(foreground=DIM)),
                    ("ok", dict(foreground=OK)), ("warn", dict(foreground=WARN)), ("bad", dict(foreground=BAD)),
                    ("info", dict(foreground=ACCENT)), ("mono", dict(font=app.f_mono, foreground=MUTED)),
                    ("b", dict(font=app.f_card))):
        t.tag_configure(tag, **kw)
    return box, t


def text_put(t, parts):
    t.configure(state="normal")
    t.delete("1.0", "end")
    for txt, tag in parts:
        t.insert("end", txt, tag)
    t.configure(state="disabled")


def show_details(app, tw):
    """Everything about one tweak: level, benefit, drawbacks, requirements, exact before -> after, live status."""
    top = tk.Toplevel(app.root, bg=BG)
    top.title(tw["title"])
    top.transient(app.root)
    W, H = px(760), px(620)
    x = app.root.winfo_rootx() + (app.root.winfo_width() - W) // 2
    y = app.root.winfo_rooty() + (app.root.winfo_height() - H) // 2
    top.geometry(f"{W}x{H}+{max(0, x)}+{max(0, y)}")
    try:
        top.iconphoto(False, app._icon)
    except Exception:
        pass
    box, t = dark_text(top, app, height=20)
    box.pack(fill="both", expand=True, padx=px(16), pady=(px(16), px(8)))
    bar = tk.Frame(top, bg=BG)
    bar.pack(fill="x", padx=px(16), pady=(0, px(14)))
    Btn(bar, app, "Close", top.destroy, kind="ghost").pack(side="right")
    tid = tw["id"]
    if not app_is_applied(app, tid) or tw.get("oneshot"):
        ok, _, _ = compat(tw)
        if ok:
            def sel():
                app.set_selected(tid, True)
                app.toast(f"Selected: {tw['title']}", "ok")
            Btn(bar, app, "Select for apply", sel, kind="primary").pack(side="right", padx=(0, px(8)))
    text_put(t, [("Loading…", "dim")])

    def work():
        rows = change_rows(tw)
        status = verify_tweak(tw) if app_is_applied(app, tid) else None
        return rows, status

    def done(res):
        if isinstance(res, Exception):
            text_put(t, [(f"Could not read details: {res}", "bad")])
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
        text_put(t, P)
    app.bg(work, done)


def app_is_applied(app, tid):
    return tid in app.applied


class SearchPage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Search", "Find any tweak by name, description, registry key or service.")
        self.query, self.level = "", "all"
        self.count = tk.Label(self.head_right, text="", bg=BG, fg=MUTED, font=app.f_small)
        self.count.pack(side="left", padx=(0, px(12)))
        self.lv_btns = {}
        for key, label in (("all", "All"), ("safe", "Safe"), ("advanced", "Advanced"), ("experimental", "Experimental")):
            b = Btn(self.head_right, app, label, lambda k=key: self.set_level(k), kind="ghost", height=30)
            b.pack(side="left", padx=(0, px(6)))
            self.lv_btns[key] = b
        Btn(self.head_right, app, "Select shown", self._select_shown, kind="ghost", height=30).pack(side="left")
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(0, px(16)))
        self.cards, self.ids = [], []
        self._paint_levels()

    def set_query(self, q):
        self.query = q.strip()
        self._schedule()

    def set_level(self, k):
        self.level = k
        self._paint_levels()
        self._schedule()

    def _paint_levels(self):
        for k, b in self.lv_btns.items():
            b.kind = "primary" if k == self.level else "ghost"
            b._paint()

    def _schedule(self):
        if getattr(self, "_job", None):
            self.after_cancel(self._job)
        self._job = self.after(220, self._rebuild)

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
            c.destroy()
        self.cards, self.ids = [], []
        hits = [t for t in ORDER if TWEAKS[t]["cat"] != "tools" and self._match(TWEAKS[t])]
        for tid in hits[:80]:
            card = TweakCard(self.area.inner, self.app, TWEAKS[tid])
            card.pack(fill="x", pady=(0, px(8)), padx=(0, px(10)))
            self.app.register_card(tid, card)
            self.cards.append(card)
            self.ids.append(tid)
        self.count.configure(text=f"{len(hits)} result{'s' if len(hits) != 1 else ''}" +
                             (f" for “{self.query}”" if self.query else ""))
        self.area.to_top()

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


class SystemPage(Page):
    TABS = (("analysis", "Analysis"), ("procs", "Processes"), ("services", "Services"), ("bench", "Benchmark"),
            ("repair", "Repair"), ("history", "History"))

    def __init__(self, parent, app):
        super().__init__(parent, app, "System Tools",
                         "Deep analysis, process / service managers, real benchmarks, Windows repair tools and "
                         "the history of every change.")
        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=px(34), pady=(0, px(12)))
        self.btns, self.tabs, self.cur = {}, {}, None
        for key, label in self.TABS:
            b = Btn(bar, app, label, lambda k=key: self.show_tab(k), kind="ghost", height=32)
            b.pack(side="left", padx=(0, px(6)))
            self.btns[key] = b
        self.body = tk.Frame(self, bg=BG)
        self.body.pack(fill="both", expand=True, padx=px(34), pady=(0, px(18)))
        self.tabs["repair"] = RepairTab(self.body, app)
        self.job = self.tabs["repair"].job
        self.show_tab("analysis")

    def show_tab(self, key):
        if key == self.cur:
            return
        if key not in self.tabs:
            self.tabs[key] = {"analysis": AnalysisTab, "procs": ProcessesTab, "services": ServicesTab,
                              "bench": BenchmarkTab, "history": HistoryTab}[key](self.body, self.app)
        if self.cur:
            self.tabs[self.cur].pack_forget()
        self.tabs[key].pack(fill="both", expand=True)
        self.cur = key
        for k, b in self.btns.items():
            b.kind = "primary" if k == key else "ghost"
            b._paint()
        self.tabs[key].on_show()

    def on_show(self):
        if self.cur:
            self.tabs[self.cur].on_show()

    def on_status(self, st):
        for tab in self.tabs.values():
            if hasattr(tab, "on_status"):
                tab.on_status(st)


class _Tab(tk.Frame if tk else object):
    def __init__(self, parent, app):
        super().__init__(parent, bg=BG)
        self.app = app

    def toolbar(self):
        f = tk.Frame(self, bg=BG)
        f.pack(fill="x", pady=(0, px(10)))
        return f

    def on_show(self):
        pass


class AnalysisTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        self.run_btn = Btn(tb, app, "Run deep analysis", self.run, kind="primary", height=34, icon="")
        self.run_btn.pack(side="left")
        self.status = tk.Label(tb, text="Reads hardware, drivers, disks, network, memory and processes. Changes "
                                        "nothing.", bg=BG, fg=MUTED, font=app.f_small)
        self.status.pack(side="left", padx=px(12))
        box, self.t = dark_text(self, app, height=24)
        box.pack(fill="both", expand=True)
        self.data = None
        self._btns = []

    def on_show(self):
        if self.data is None and not getattr(self, "_running", False):
            self.run()

    def run(self):
        self._running = True
        self.run_btn.set_enabled(False)
        self.status.configure(text="Analyzing… (about 5-15 seconds)", fg=ACCENT)
        self.app.bg(run_analysis, self._done)

    def _done(self, data):
        self._running = False
        self.run_btn.set_enabled(True)
        if isinstance(data, Exception):
            self.status.configure(text=f"Analysis failed: {data}", fg=BAD)
            return
        self.data = data
        self.status.configure(text=time.strftime("Last run %H:%M:%S") +
                              (f"  ·  {data['err']}" if data.get("err") else ""), fg=MUTED)
        self.app.on_hw_ready()
        self.render()

    def render(self):
        d, t, app = self.data, self.t, self.app
        deep, fast = d["deep"] or {}, hw_fast()
        for b in self._btns:
            b.destroy()
        self._btns = []
        t.configure(state="normal")
        t.delete("1.0", "end")
        kv = lambda k, v: (t.insert("end", f"{k:<22}", "k"), t.insert("end", f"{v}\n", "v"))
        sec = lambda s: t.insert("end", s.upper() + "\n", "sec")
        # findings first
        findings = build_findings(d, self.app.applied)
        sec("Findings")
        icon = {"bad": "✖", "warn": "⚠", "info": "ℹ", "ok": "✔"}
        for f in findings:
            t.insert("end", f" {icon[f['sev']]}  ", f["sev"])
            t.insert("end", f["title"], "b")
            fix = f.get("fix")
            ftw = get_tweak(fix) if fix else None
            if ftw and compat(ftw)[0] and (fix not in self.app.applied or ftw.get("oneshot")):
                t.insert("end", "   ")
                b = Btn(t, app, "Select fix" if fix not in self.app.selected else "Selected", lambda x=fix: self._fix(x),
                        kind="ghost", bg="#0a1018", height=24)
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
        board = deep.get("board") or {}
        bios = deep.get("bios") or {}
        kv("Motherboard", f"{board.get('maker', '?')} {board.get('model', '')}".strip())
        kv("BIOS", f"{bios.get('ver', '?')} ({bios.get('date', '?')})")
        osd = deep.get("os") or {}
        kv("Windows", f"{osd.get('caption', '?')}  ·  build {osd.get('build', fast['build'])}  ·  "
                      f"{osd.get('arch', '')}")
        kv("Device type", "Laptop / portable" if hw_is_laptop() else "Desktop")
        plan = (deep.get("plan") or "").split(":")[-1].strip()
        kv("Power plan", plan or "?")
        kv("Virtualization", f"firmware {'on' if cpu.get('virt') else 'off/unknown'}  ·  hypervisor "
                             f"{'running' if (deep.get('cs') or {}).get('hyperv') else 'not running'}  ·  VBS "
                             f"{ {'0': 'off', '1': 'enabled, not running', '2': 'running'}.get(str(deep.get('vbs')), '?')}")
        sec("\nCPU")
        tc = d["top_cpu"]
        kv("Busiest processes", ", ".join(f"{p['name']} {p['cpu']:.1f}%" for p in tc[:5]) or "-")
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
            kv(str(g.get("name"))[:22], f"driver {g.get('driver', '?')} ({g.get('date', '?')})  ·  "
                                        f"{g.get('w') or '?'}x{g.get('h') or '?'} @ {g.get('hz') or '?'} Hz")
        if d.get("gpu3d") is not None:
            kv("3D load right now", f"{d['gpu3d']:.1f} %")
        sec("\nStorage")
        dk = hw_disks()
        for disk in _as_list(deep.get("disks")):
            kv(str(disk.get("name"))[:22], f"{disk.get('media')}  ·  {disk.get('bus')}  ·  "
                                           f"{fmt_bytes(int(disk.get('size') or 0))}  ·  health "
                                           f"{disk.get('health')}")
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
            kv(str(n.get("name"))[:22], f"{n.get('status')}  ·  {n.get('speed') or ''}  ·  "
                                        f"{n.get('desc')}")
        for x in _as_list(deep.get("dns")):
            kv("DNS " + str(x.get("alias"))[:18], ", ".join(_as_list(x.get("servers"))))
        kv("Gateway", ", ".join(_as_list(deep.get("gw"))) or "-")
        sec("\nSecurity (reported, never changed)")
        av = deep.get("av") or {}
        kv("Defender real-time", {True: "on", False: "OFF"}.get(av.get("rt"), "unknown / other antivirus"))
        kv("Firewall", ", ".join(f"{x.get('n')} {'on' if x.get('on') else 'OFF'}" for x in _as_list(deep.get("fw")))
           or "unknown")
        t.configure(state="disabled")

    def _fix(self, tid):
        self.app.set_selected(tid, True)
        self.app.toast(f"Selected: {get_tweak(tid)['title']} - review it on Apply.", "ok")
        self.render()


PROTECTED_PROCS = {"system", "idle", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
                   "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe",
                   "memory compression", "secure system", "msmpeng.exe", "securityhealthservice.exe", "nissrv.exe",
                   "easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "vgc.exe", "audiodg.exe",
                   "sihost.exe", "ctfmon.exe", "explorer.exe", "spoolsv.exe", "wudfhost.exe", "conhost.exe"}


class ProcessesTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        Btn(tb, app, "Refresh", self.refresh, kind="ghost", height=32, icon="").pack(side="left")
        self.group = Toggle(tb, app, value=True, bg=BG, command=lambda v: self.render())
        self.group.pack(side="left", padx=(px(14), px(6)))
        tk.Label(tb, text="Group by name", bg=BG, fg=TEXT, font=app.f_body).pack(side="left")
        self.end_btn = Btn(tb, app, "End process", self._end, kind="danger", height=32)
        self.end_btn.pack(side="right")
        self.summary = tk.Label(tb, text="", bg=BG, fg=MUTED, font=app.f_small)
        self.summary.pack(side="right", padx=px(12))
        wrap, self.tv = make_tree(self, app, [("name", "Process"), ("count", "Count"), ("cpu", "CPU"),
                                              ("ws", "Memory (working set)"), ("priv", "Private bytes"),
                                              ("pid", "PID")], [260, 60, 70, 150, 130, 80], height=18)
        wrap.pack(fill="both", expand=True)
        tk.Label(self, text="CPU is measured over 1 second. Private bytes = memory only this process uses. Windows "
                            "core, security and anti-cheat processes cannot be ended from here.",
                 bg=BG, fg=DIM, font=app.f_small, anchor="w").pack(fill="x", pady=(px(6), 0))
        self.rows = []
        self._busy = False

    def on_show(self):
        self.refresh()
        self._auto()

    def _auto(self):
        if getattr(self, "_auto_job", None):
            self.after_cancel(self._auto_job)
        self._auto_job = self.after(5000, self._auto_tick)

    def _auto_tick(self):
        if self.winfo_ismapped() and self.app.root.state() != "withdrawn":
            self.refresh()
        self._auto()

    def refresh(self):
        if self._busy:
            return
        self._busy = True
        self.app.bg(lambda: process_usage(1.0), self._done)

    def _done(self, rows):
        self._busy = False
        if isinstance(rows, Exception):
            return
        self.rows = rows
        self.render()

    def render(self):
        tv = self.tv
        sel = tv.selection()
        sel_name = tv.set(sel[0], "name") if sel else None
        tv.delete(*tv.get_children(""))
        rows = self.rows
        tot_ws = sum(r["ws"] for r in rows)
        self.summary.configure(text=f"{len(rows)} processes  ·  {fmt_bytes(tot_ws)} working set  ·  "
                                    f"CPU {sum(r['cpu'] for r in rows):.0f}%")
        if self.group.value:
            agg = {}
            for r in rows:
                a = agg.setdefault(r["name"], {"name": r["name"], "count": 0, "cpu": 0.0, "ws": 0, "priv": 0,
                                                 "pid": r["pid"]})
                a["count"] += 1
                a["cpu"] += r["cpu"]
                a["ws"] += r["ws"]
                a["priv"] += r["priv"]
            data = sorted(agg.values(), key=lambda a: -a["priv"])
        else:
            data = sorted(({**r, "count": 1} for r in rows), key=lambda a: -a["priv"])
        for a in data:
            tag = ("dim",) if a["name"].lower() in PROTECTED_PROCS else ()
            iid = tv.insert("", "end", values=(a["name"], a["count"], f"{a['cpu']:.1f} %", fmt_bytes(a["ws"]),
                                               fmt_bytes(a["priv"]), a["pid"] if a["count"] == 1 else "-"), tags=tag)
            if a["name"] == sel_name:
                tv.selection_set(iid)

    def _end(self):
        sel = self.tv.selection()
        if not sel:
            self.app.toast("Select a process first.", "warn")
            return
        name, pid = self.tv.set(sel[0], "name"), self.tv.set(sel[0], "pid")
        if name.lower() in PROTECTED_PROCS or name.lower() == FN_EXE.lower() or str(os.getpid()) == pid:
            self.app.toast(f"{name} is protected (Windows core, security, anti-cheat or the game).", "err")
            return
        cnt = self.tv.set(sel[0], "count")
        what = f"all {cnt} '{name}' processes" if pid == "-" else f"'{name}' (PID {pid})"
        if not messagebox.askyesno(APP_NAME, f"End {what}?\n\nUnsaved work in that program is lost.",
                                   parent=self.app.root):
            return
        cmd = ["taskkill", "/F", "/IM", name] if pid == "-" else ["taskkill", "/F", "/PID", str(int(pid))]

        def done(res):
            rc, out = res if not isinstance(res, Exception) else (-1, str(res))
            self.app.toast(f"Ended {name}." if rc == 0 else f"Could not end {name}: {out.strip()[:120]}",
                           "ok" if rc == 0 else "err")
            self.refresh()
        self.app.bg(lambda: run(cmd, timeout=30), done)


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


class ServicesTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        tb = self.toolbar()
        self.q = tk.StringVar()
        e = tk.Entry(tb, textvariable=self.q, bg=CARD, fg=TEXT, insertbackground=TEXT, relief="flat",
                     font=app.f_body, highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER_SEL,
                     width=28)
        e.pack(side="left", ipady=px(5))
        self.q.trace_add("write", lambda *a: self.render())
        self.running = Toggle(tb, app, value=False, bg=BG, command=lambda v: self.render())
        self.running.pack(side="left", padx=(px(14), px(6)))
        tk.Label(tb, text="Running only", bg=BG, fg=TEXT, font=app.f_body).pack(side="left")
        Btn(tb, app, "Refresh", self.refresh, kind="ghost", height=32, icon="").pack(side="left", padx=px(12))
        Btn(tb, app, "Open Windows Services", lambda: os.startfile("services.msc"), kind="ghost",
            height=32).pack(side="right")
        wrap, self.tv = make_tree(self, app, [("name", "Service"), ("display", "Display name"), ("start", "Startup"),
                                              ("state", "Status"), ("kind", "Safety")],
                                  [170, 330, 110, 90, 130], height=16)
        wrap.pack(fill="both", expand=True)
        self.tv.bind("<<TreeviewSelect>>", lambda e: self._sel())
        bb = tk.Frame(self, bg=BG)
        bb.pack(fill="x", pady=(px(8), 0))
        self.info = tk.Label(bb, text="Select a service.", bg=BG, fg=MUTED, font=app.f_small, anchor="w",
                             justify="left")
        self.info.pack(side="left", fill="x", expand=True)
        self.b_dis = Btn(bb, app, "Disable", lambda: self._set(4), kind="danger", height=32)
        self.b_dis.pack(side="right")
        self.b_man = Btn(bb, app, "Set to Manual", lambda: self._set(3), kind="ghost", height=32)
        self.b_man.pack(side="right", padx=(0, px(8)))
        self.catalog = {}
        for tid in ORDER:
            for op in TWEAKS[tid]["ops"]:
                if op[0] == "svc":
                    self.catalog.setdefault(op[1].lower(), TWEAKS[tid]["title"])
        self.rows = []
        self._sel()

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
            self.info.configure(text=f"Could not list services: {rows}", fg=BAD)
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
        tv = self.tv
        tv.delete(*tv.get_children(""))
        q = self.q.get().strip().lower()
        for r in sorted(self.rows, key=lambda r: r["display"].lower()):
            if self.running.value and r["state"] != "Running":
                continue
            if q and q not in r["name"].lower() and q not in r["display"].lower():
                continue
            k = self._kind(r)
            start = SVC_START_TXT.get(r["start"], "?") + (" (delayed)" if r["delayed"] and r["start"] == 2 else "")
            tag = ("dim",) if k == "Protected" else ("ok",) if f"svc|{r['name']}|" in " ".join(self.app.applied) \
                else ()
            tv.insert("", "end", iid=r["name"], values=(r["name"], r["display"], start, r["state"], k), tags=tag)
        self._sel()

    def _sel(self):
        sel = self.tv.selection()
        if not sel:
            self.info.configure(text="Select a service. Protected services (Windows core, networking, audio, "
                                     "security, updates, anti-cheat) can't be changed here.", fg=MUTED)
            self.b_man.set_enabled(False)
            self.b_dis.set_enabled(False)
            return
        name = sel[0]
        r = next((x for x in self.rows if x["name"] == name), None)
        if not r:
            return
        k = self._kind(r)
        txt = f"{r['display']}  ·  {k}"
        if name.lower() in self.catalog:
            txt += f"  ·  part of tweak: {self.catalog[name.lower()]}"
        self.info.configure(text=txt, fg=BAD if k == "Protected" else TEXT)
        can = k != "Protected"
        self.b_man.set_enabled(can and (r["start"] or 0) < 3)
        self.b_dis.set_enabled(can and (r["start"] or 0) < 4)

    def _set(self, target):
        sel = self.tv.selection()
        if not sel:
            return
        name = sel[0]
        tid = f"svc|{name}|{target}"
        tw = make_svc_tweak(tid)
        if not tw:
            self.app.toast("This service can't be changed.", "err")
            return
        r = next((x for x in self.rows if x["name"] == name), {})
        msg = (f"Set '{r.get('display', name)}' to {SVC_START_TXT[target]}?\n\n"
               f"The current startup type is saved and you can undo it from Restore.")
        if self._kind(r).startswith("Other"):
            msg += ("\n\nADVANCED: this service isn't in the curated list. Only continue if you know what it does - "
                    "some programs or devices may stop working until you revert it.")
        if not messagebox.askyesno(APP_NAME, msg, parent=self.app.root, icon="warning"):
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
        self.dur = 30
        self.dbtn = {}
        tk.Label(tb, text="Duration", bg=BG, fg=MUTED, font=app.f_small).pack(side="left", padx=(0, px(8)))
        for s in (15, 30, 60):
            b = Btn(tb, app, f"{s} s", lambda s=s: self._set_dur(s), kind="ghost", height=30)
            b.pack(side="left", padx=(0, px(6)))
            self.dbtn[s] = b
        self.run_btn = Btn(tb, app, "Run benchmark", self.run, kind="primary", height=34, icon="")
        self.run_btn.pack(side="left", padx=(px(10), 0))
        self.prog = tk.Label(tb, text="", bg=BG, fg=ACCENT, font=app.f_small)
        self.prog.pack(side="left", padx=px(12))
        tk.Label(self, text="Leave the PC idle while it runs (close games and downloads). Everything shown is measured "
                            "on this PC - nothing is estimated. Frame times need a capture tool such as PresentMon, so "
                            "they are not measured here. Run once before and once after applying (and restarting) to "
                            "compare.", bg=BG, fg=DIM, font=app.f_small, anchor="w", justify="left",
                 wraplength=px(860)).pack(fill="x", pady=(0, px(8)))
        top = tk.Frame(self, bg=BG)
        top.pack(fill="both", expand=True)
        wrap, self.tv = make_tree(top, app, [("when", "When"), ("label", "Label"), ("applied", "Tweaks"),
                                             ("procs", "Processes"), ("cpu", "CPU"), ("dpc", "DPC"),
                                             ("ram", "RAM"), ("ping", "Ping")],
                                  [140, 150, 60, 80, 70, 70, 90, 120], height=6)
        wrap.pack(fill="x")
        self.tv.bind("<<TreeviewSelect>>", lambda e: self.compare())
        bb = tk.Frame(top, bg=BG)
        bb.pack(fill="x", pady=px(6))
        Btn(bb, app, "Set as baseline", self._baseline, kind="ghost", height=30).pack(side="left")
        Btn(bb, app, "Delete run", self._delete, kind="ghost", height=30).pack(side="left", padx=px(8))
        box, self.t = dark_text(top, app, height=14)
        box.pack(fill="both", expand=True)
        self.data = load_json(BENCH_FILE, {"runs": [], "baseline": None})
        self._set_dur(30)
        self.render()

    def _set_dur(self, s):
        self.dur = s
        for k, b in self.dbtn.items():
            b.kind = "primary" if k == s else "ghost"
            b._paint()

    def run(self):
        self.run_btn.set_enabled(False)
        self.prog.configure(text="Measuring… 0%")

        def progress(f):
            self.app.link.q.put(("cb", lambda v: self.prog.configure(text=f"Measuring… {int(v * 100)}%"), f))
        dur = self.dur
        self.app.bg(lambda: run_benchmark(dur, progress), self._done)

    def _done(self, res):
        self.run_btn.set_enabled(True)
        if isinstance(res, Exception):
            self.prog.configure(text=f"Benchmark failed: {res}", fg=BAD)
            return
        self.prog.configure(text="Done.", fg=OK)
        n = len(self.app.applied)
        runs = self.data.setdefault("runs", [])
        rid = int(time.time())
        runs.append({"id": rid, "ts": time.time(), "label": f"Run {len(runs) + 1}" + (" (before tweaks)" if not n
                                                                                       else f" ({n} tweaks)"),
                     "applied": n, "duration": self.dur, "m": res})
        if not self.data.get("baseline"):
            self.data["baseline"] = rid
        save_json(BENCH_FILE, self.data)
        self.render(select=rid)

    def render(self, select=None):
        tv = self.tv
        tv.delete(*tv.get_children(""))
        base = self.data.get("baseline")
        for r in self.data.get("runs", []):
            m = r["m"]
            p = (m.get("ping") or {}).get("Cloudflare") or {}
            tv.insert("", "end", iid=str(r["id"]), values=(
                time.strftime("%d %b %H:%M", time.localtime(r["ts"])),
                r["label"] + ("  ★" if r["id"] == base else ""), r["applied"],
                f"{m['procs']:.0f}" if m.get("procs") is not None else "-",
                f"{m['cpu_avg']:.1f}%" if m.get("cpu_avg") is not None else "-",
                f"{m['dpc']:.2f}%" if m.get("dpc") is not None else "-",
                fmt_bytes(m["ram"]) if m.get("ram") else "-",
                f"{p['avg']:.0f} ms ±{p['jitter']:.0f}" if p.get("avg") is not None else "-"))
        kids = tv.get_children("")
        if select and str(select) in kids:
            tv.selection_set(str(select))
        elif kids:
            tv.selection_set(kids[-1])
        self.compare()

    def _run(self, rid):
        return next((r for r in self.data.get("runs", []) if str(r["id"]) == str(rid)), None)

    def compare(self):
        sel = self.tv.selection()
        cur = self._run(sel[0]) if sel else None
        base = self._run(self.data.get("baseline"))
        if not cur:
            text_put(self.t, [("No runs yet. Press 'Run benchmark' to measure this PC.\n", "dim")])
            return
        P = [(f"{cur['label']}", "h"), (f"   measured {cur['duration']} s\n", "dim")]
        if base and base["id"] != cur["id"]:
            P.append((f"compared with baseline: {base['label']}\n\n", "dim"))
        else:
            P.append(("(this is the baseline - run again after applying tweaks to compare)\n\n", "dim"))
        brows = {lbl: v for lbl, v, _, _ in bench_rows(base["m"])} if base and base["id"] != cur["id"] else {}
        for lbl, v, fmt, lower in bench_rows(cur["m"]):
            if v is None:
                P.append((f"{lbl:<34}", "k"))
                P.append(("not available" + (" (needs admin)" if "boot" in lbl else "") + "\n", "dim"))
                continue
            P.append((f"{lbl:<34}", "k"))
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
        text_put(self.t, P)

    def _baseline(self):
        sel = self.tv.selection()
        if sel:
            self.data["baseline"] = int(sel[0])
            save_json(BENCH_FILE, self.data)
            self.render(select=sel[0])

    def _delete(self):
        sel = self.tv.selection()
        if not sel:
            return
        self.data["runs"] = [r for r in self.data.get("runs", []) if str(r["id"]) != sel[0]]
        if str(self.data.get("baseline")) == sel[0]:
            self.data["baseline"] = self.data["runs"][0]["id"] if self.data["runs"] else None
        save_json(BENCH_FILE, self.data)
        self.render()


class RepairTab(_Tab):
    def __init__(self, parent, app):
        super().__init__(parent, app)
        area = ScrollArea(self, app)
        area.pack(fill="both", expand=True)
        for tid in [t for t in ORDER if TWEAKS[t]["cat"] == "tools"]:
            tw = TWEAKS[tid]
            card = HoverCard(area.inner, app)
            card.pack(fill="x", pady=(0, px(6)), padx=(0, px(10)))
            b = Btn(card, app, "Run", lambda t=tid: self.run(t), kind="ghost", bg=CARD, height=30)
            b.pack(side="right", padx=px(14))
            info = tk.Frame(card, bg=CARD)
            info.pack(side="left", fill="x", expand=True, padx=px(16), pady=px(9))
            row = tk.Frame(info, bg=CARD)
            row.pack(fill="x")
            t1 = tk.Label(row, text=tw["title"], bg=CARD, fg=TEXT, font=app.f_card, anchor="w")
            t1.pack(side="left")
            chip(row, tw.get("level", "safe"), CARD).pack(side="left", padx=px(8))
            t2 = tk.Label(info, text=tw["desc"] + (("  ⚠ " + tw["warn"]) if tw.get("warn") else ""), bg=CARD,
                          fg=MUTED, font=app.f_small, anchor="w", justify="left", wraplength=px(700))
            t2.pack(fill="x")
            card.track(info, row, t1, t2)
            card._buttons = [b]
            orig = card._paint

            def paint(card=card, b=b, orig=orig):
                orig()
                b.configure(bg=lerp_color(CARD, CARD_H, card.h))
            card._paint = paint
        links = tk.Frame(area.inner, bg=BG)
        links.pack(fill="x", pady=(px(4), px(4)))
        for label, target in (("Open System Restore", "rstrui.exe"), ("Windows Security", "windowsdefender:"),
                              ("Windows Update", "ms-settings:windowsupdate"),
                              ("Storage settings", "ms-settings:storagesense")):
            Btn(links, app, label, lambda t=target: self._open(t), kind="ghost", height=30).pack(side="left",
                                                                                                padx=(0, px(8)))
        self.job = JobPanel(self, app, lines=7)
        self.job.pack(fill="x", pady=(px(10), 0))

    def _open(self, target):
        try:
            os.startfile(target)
        except OSError as ex:
            self.app.toast(f"Could not open: {ex}", "err")

    def run(self, tid):
        tw = TWEAKS[tid]
        if tw.get("level") == "advanced" and not messagebox.askyesno(
                APP_NAME, f"{tw['title']}\n\n{tw['desc']}\n\n⚠ {tw.get('warn') or ''}\n\nRun it now?",
                parent=self.app.root, icon="warning"):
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
        Btn(tb, app, "Refresh", self.refresh, kind="ghost", height=32, icon="").pack(side="left")
        Btn(tb, app, "Open full log", lambda: self._open(LOG_FILE), kind="ghost", height=32).pack(side="left",
                                                                                                 padx=px(8))
        Btn(tb, app, "Export backup…", lambda: export_backup(app), kind="ghost", height=32).pack(side="left")
        wrap, self.tv = make_tree(self, app, [("when", "When"), ("action", "Action"), ("items", "Items"),
                                              ("result", "Result")], [150, 110, 420, 220], height=10)
        wrap.pack(fill="x")
        self.tv.bind("<<TreeviewSelect>>", lambda e: self._detail())
        box, self.t = dark_text(self, app, height=12)
        box.pack(fill="both", expand=True, pady=(px(8), 0))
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
        tv = self.tv
        tv.delete(*tv.get_children(""))
        for i, h in enumerate(self.hist):
            names = ", ".join(x["title"] for x in h.get("items", []))
            res = f"{h.get('ok', 0)} done · {h.get('skipped', 0)} skipped · {h.get('failed', 0)} failed"
            tv.insert("", "end", iid=str(i), values=(time.strftime("%d %b %Y %H:%M", time.localtime(h["ts"])),
                                                     h["kind"].capitalize(), names[:120], res),
                      tags=("warn",) if h.get("failed") else ())
        if self.hist:
            tv.selection_set("0")
        else:
            text_put(self.t, [("No changes recorded yet. Every apply / revert / repair run is listed here.\n", "dim")])

    def _detail(self):
        sel = self.tv.selection()
        if not sel:
            return
        h = self.hist[int(sel[0])]
        P = [(f"{h['kind'].capitalize()} - {time.strftime('%d %b %Y %H:%M:%S', time.localtime(h['ts']))}\n", "h")]
        if h.get("restore_point"):
            P.append((f"System Restore point: {h['restore_point']}\n", "dim"))
        if h.get("reboot"):
            P.append(("A restart was required to finish.\n", "warn"))
        for it in h.get("items", []):
            tag = {"ok": "ok", "skipped": "dim", "failed": "bad"}.get(it.get("result"), "v")
            P.append((f"  {it.get('result', '?'):<8}", tag))
            P.append((f" {it['title']}\n", "v"))
            if it.get("why"):
                P.append((f"            {it['why']}\n", "dim"))
        text_put(self.t, P)


def export_backup(app):
    path = filedialog.asksaveasfilename(parent=app.root, title="Export backup", defaultextension=".json",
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


class Sidebar(tk.Canvas if tk else object):
    def __init__(self, parent, app):
        self.app = app
        self.Wd = px(240)
        super().__init__(parent, width=self.Wd, bg=SIDEBAR, highlightthickness=0, bd=0)
        w = self.Wd
        self.bolts = draw_logo(self, app, w / 2, px(22), 23, SIDEBAR)
        self.items, self.order = {}, []
        self._ph = "Search tweaks\u2026"
        self.search = tk.Entry(self, bg=CARD, fg=DIM, insertbackground=TEXT, relief="flat", font=app.f_body,
                               highlightthickness=1, highlightbackground=BORDER, highlightcolor=BORDER_SEL)
        self.search.insert(0, self._ph)
        self.create_window(px(14), px(106), window=self.search, anchor="nw", width=w - px(28), height=px(30))
        self.search.bind("<FocusIn>", self._s_in)
        self.search.bind("<FocusOut>", self._s_out)
        self.search.bind("<KeyRelease>", self._s_key)
        y = px(148)
        pending_text = []
        for entry in NAV:
            if isinstance(entry, str):
                pending_text.append(("sec", entry, y))
                y += px(22)
                continue
            key, label, icon = entry
            h = px(31)
            hov = round_rect(self, px(12), y, w - px(12), y + h, px(9), fill=SIDEBAR, outline="")
            self.items[key] = {"y": y, "h": h, "hov": hov, "t": 0.0, "a": 0.0, "label": label, "icon": icon}
            self.order.append(key)
            y += h + px(2)
        self.act = round_rect(self, px(12), 0, w - px(12), px(38), px(9), fill=NAV_ACTIVE, outline="")
        self.bar = round_rect(self, px(12), 0, px(15), px(20), px(2), fill=ACCENT, outline="")
        self.itemconfigure(self.act, state="hidden")
        self.itemconfigure(self.bar, state="hidden")
        for kind, text, yy in pending_text:
            self.create_text(px(26), yy + px(13), text=text, anchor="w", font=app.f_section, fill=DIM)
        for key in self.order:
            it = self.items[key]
            cy = it["y"] + it["h"] / 2
            it["ic"] = self.create_text(px(34), cy, text=it["icon"], font=app.f_icon_s, fill=MUTED)
            it["tx"] = self.create_text(px(56), cy, text=it["label"], font=app.f_nav, fill=MUTED, anchor="w")
        a = self.items["apply"]
        self.badge_bg = round_rect(self, 0, 0, 1, 1, px(9), fill=ACCENT, outline="")
        self.badge_tx = self.create_text(0, 0, text="", font=app.f_chip, fill=ACCENT_INK)
        self.badge_n = 0
        self._set_badge_geom(a)
        self.act_y = None
        self.active = None
        self.hovered = None
        # status area
        self.line = self.create_line(w - 1, 0, w - 1, 1, fill=BORDER)
        self.st_ring = self.create_oval(0, 0, 1, 1, outline=OK, width=max(1, px(1)))
        self.st_dot = self.create_oval(0, 0, 1, 1, fill=DIM, outline="")
        self.st_tx = self.create_text(0, 0, text="Starting\u2026", font=app.f_small, fill=MUTED, anchor="w")
        self.st_sub = self.create_text(0, 0, text=f"v{VERSION}", font=app.f_small, fill=DIM, anchor="w")
        self.online = None
        self.bind("<Configure>", self._layout)
        self.bind("<Motion>", self._motion)
        self.bind("<Leave>", lambda e: self._set_hover(None))
        self.bind("<Button-1>", self._click)
        self.dot_col = OK
        self._ambient()

    def _s_in(self, e):
        if self.search.get() == self._ph:
            self.search.delete(0, "end")
            self.search.configure(fg=TEXT)

    def _s_out(self, e):
        if not self.search.get():
            self.search.insert(0, self._ph)
            self.search.configure(fg=DIM)

    def _s_key(self, e):
        if e.keysym == "Escape":
            self.search.delete(0, "end")
            self.app.root.focus_set()
            return
        q = self.search.get()
        if q != self._ph and (q.strip() or self.app.current == "search"):
            self.app.search(q)

    def set_active_none(self):
        self.itemconfigure(self.act, state="hidden")
        self.itemconfigure(self.bar, state="hidden")
        old, self.active, self.act_y = self.active, None, None
        if old:
            item = self.items[old]
            s0 = item["a"]

            def step2(e, item=item, s0=s0):
                item["a"] = s0 * (1 - e)
                self._paint_text(item)
            self.app.ticker.animate(("nav_a", old), 0.3, step2)

    def _set_badge_geom(self, it):
        cy = it["y"] + it["h"] / 2
        txt = str(self.badge_n)
        bw = max(px(22), self.app.f_chip.measure(txt) + px(12))
        x2 = self.Wd - px(22)
        self.coords(self.badge_bg, *rr_points(x2 - bw, cy - px(9), x2, cy + px(9), px(9)))
        self.coords(self.badge_tx, x2 - bw / 2, cy)
        st = "normal" if self.badge_n else "hidden"
        self.itemconfigure(self.badge_bg, state=st)
        self.itemconfigure(self.badge_tx, state=st, text=txt)

    def set_badge(self, n):
        changed = n != self.badge_n
        self.badge_n = n
        self._set_badge_geom(self.items["apply"])
        if changed and n:
            def step(e):
                self.itemconfigure(self.badge_bg, fill=lerp_color("#ffffff", ACCENT, e))
            self.app.ticker.animate("badge", 0.5, step)

    def _layout(self, e):
        h = e.height
        w = self.Wd
        self.coords(self.line, w - 1, 0, w - 1, h)
        y = h - px(44)
        self.coords(self.st_dot, px(26) - px(4), y - px(4), px(26) + px(4), y + px(4))
        self.coords(self.st_ring, px(26) - px(4), y - px(4), px(26) + px(4), y + px(4))
        self.coords(self.st_tx, px(40), y)
        self.coords(self.st_sub, px(40), y + px(18))

    def _ambient(self):
        """Logo glow + engine pulse on a light 20 fps timer (kept off the 60 fps ticker to save CPU)."""
        try:
            t = time.perf_counter()
            p = ease_in_out((math.sin(t * 2 * math.pi / 4.8) + 1) / 2)
            col = lerp_color(ACCENT, ACCENT_H, p)
            for b in self.bolts:
                self.itemconfigure(b, fill=col)
            if self.online:
                c = self.coords(self.st_dot)
                y = (c[1] + c[3]) / 2
                e = ((t % 2.2) / 1.8)
                if e <= 1.0:
                    e = ease_out(e)
                    r = px(4) + px(7) * e
                    self.coords(self.st_ring, px(26) - r, y - r, px(26) + r, y + r)
                    self.itemconfigure(self.st_ring, outline=lerp_color(self.dot_col, SIDEBAR, e))
                else:
                    self.itemconfigure(self.st_ring, outline=SIDEBAR)
            self.after(50, self._ambient)
        except tk.TclError:
            pass

    def set_engine(self, st):
        online = bool(st)
        if st:
            txt = "Running" + ("" if st.get("admin") else " (not admin)")
            sub = f"pid {st['pid']}  \u00b7  v{VERSION}"
            col = OK if st.get("admin") else WARN
        else:
            txt, sub, col = "Not ready", f"v{VERSION}", BAD
        self.dot_col = col
        self.itemconfigure(self.st_dot, fill=col)
        self.itemconfigure(self.st_tx, text=txt)
        self.itemconfigure(self.st_sub, text=sub)
        if online != self.online:
            self.online = online
            if not online:
                self.itemconfigure(self.st_ring, outline=SIDEBAR)

    def _key_at(self, y):
        for k in self.order:
            it = self.items[k]
            if it["y"] <= y <= it["y"] + it["h"]:
                return k
        return None

    def _motion(self, e):
        self._set_hover(self._key_at(e.y))

    def _set_hover(self, key):
        if key == self.hovered:
            return
        old, self.hovered = self.hovered, key
        self.configure(cursor="hand2" if key else "arrow")
        for k, target in ((old, 0.0), (key, 1.0)):
            if not k:
                continue
            it = self.items[k]
            start = it["t"]

            def step(e, it=it, start=start, target=target):
                it["t"] = start + (target - start) * e
                self.itemconfigure(it["hov"], fill=lerp_color(SIDEBAR, NAV_HOVER, it["t"]))
                self._paint_text(it)
            self.app.ticker.animate(("nav", k), 0.18, step)

    def _paint_text(self, it):
        base = lerp_color(MUTED, TEXT, max(it["t"] * 0.7, it["a"]))
        self.itemconfigure(it["tx"], fill=base)
        self.itemconfigure(it["ic"], fill=lerp_color(base, ACCENT, it["a"]))

    def _click(self, e):
        k = self._key_at(e.y)
        if k:
            self.app.show(k)

    def set_active(self, key):
        it = self.items[key]
        ty = it["y"]
        h = it["h"]
        w = self.Wd

        def place(y):
            self.coords(self.act, *rr_points(px(12), y, w - px(12), y + h, px(9)))
            self.coords(self.bar, *rr_points(px(12), y + px(10), px(15), y + h - px(10), px(2)))
        self.itemconfigure(self.act, state="normal")
        self.itemconfigure(self.bar, state="normal")
        if self.act_y is None:
            self.act_y = ty
            place(ty)
        else:
            start = self.act_y

            def step(e):
                self.act_y = start + (ty - start) * e
                place(self.act_y)
            self.app.ticker.animate("nav_active", 0.32, step)
        old, self.active = self.active, key
        for k, target in ((old, 0.0), (key, 1.0)):
            if not k:
                continue
            item = self.items[k]
            s0 = item["a"]

            def step2(e, item=item, s0=s0, target=target):
                item["a"] = s0 + (target - s0) * e
                self._paint_text(item)
            self.app.ticker.animate(("nav_a", k), 0.3, step2)
        self.tag_raise(self.badge_bg)
        self.tag_raise(self.badge_tx)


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
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass
        self.root = root = tk.Tk()
        root.withdraw()
        _S = max(1.0, root.winfo_fpixels("1i") / 96.0)
        root.title(WINDOW_TITLE)
        root.configure(bg=BG)
        self._fonts_keep = []
        self._init_fonts()
        setup_ttk(self)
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
        try:
            self._icon = make_icon(64)
            root.iconphoto(True, self._icon)
        except Exception:
            pass
        self.sidebar = Sidebar(root, self)
        self.sidebar.pack(side="left", fill="y")
        self.stage = tk.Frame(root, bg=BG)
        self.stage.pack(side="left", fill="both", expand=True)
        self.pages = {}
        self.current = None
        self.toast_frame = None
        self.link = WorkerLink(self)
        root.bind_all("<MouseWheel>", self._on_wheel)
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        W, H = px(1220), px(780)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        W, H = min(W, sw - px(40)), min(H, sh - px(80))
        root.geometry(f"{W}x{H}+{(sw - W) // 2}+{max(0, (sh - H) // 2 - px(20))}")
        root.minsize(min(px(1040), W), min(px(700), H))
        self.sidebar.set_badge(len(self.selected))
        self.show("dash")
        try:
            root.attributes("-alpha", 0.0)
        except tk.TclError:
            pass
        root.deiconify()
        self._dark_titlebar()
        self.ticker.animate("fadein", 0.35, lambda e: root.attributes("-alpha", e))
        self.link.start()
        self.bg(hw_deep, lambda r: self.on_hw_ready())  # full hardware scan in the background
        threading.Thread(target=self._stats_loop, daemon=True).start()
        root.after(100, self._drain)
        root.after(300, self._watch_show_event)

    def _init_fonts(self):
        fams = set(tkfont.families())
        self.head_family = "Bahnschrift" if "Bahnschrift" in fams else "Segoe UI"
        self.body_family = "Segoe UI"
        self.icon_family = "Segoe Fluent Icons" if "Segoe Fluent Icons" in fams else "Segoe MDL2 Assets"
        mk = lambda fam, size, weight="normal": tkfont.Font(family=fam, size=size, weight=weight)
        self.f_title = mk(self.head_family, 22, "bold")
        self.f_hero = mk(self.head_family, 24, "bold")
        self.f_big = mk(self.head_family, 22, "bold")
        self.f_card = mk("Segoe UI Semibold", 11)
        self.f_body = mk(self.body_family, 10)
        self.f_small = mk(self.body_family, 9)
        self.f_chip = mk(self.body_family, 7, "bold")
        self.f_btn = mk("Segoe UI Semibold", 10)
        self.f_nav = mk(self.body_family, 10)
        self.f_section = mk(self.body_family, 8, "bold")
        self.f_mono = mk("Consolas", 9)
        self.f_icon = mk(self.icon_family, 14)
        self.f_icon_s = mk(self.icon_family, 11)

    def _dark_titlebar(self):
        try:
            self.root.update_idletasks()
            hwnd = u32.GetParent(self.root.winfo_id())
            dwm = ctypes.WinDLL("dwmapi")
            on = ctypes.c_int(1)
            if dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 20, ctypes.byref(on), 4) != 0:
                dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 19, ctypes.byref(on), 4)
            r, g, b = hex2rgb(SIDEBAR)
            col = ctypes.c_int(r | (g << 8) | (b << 16))
            dwm.DwmSetWindowAttribute(wintypes.HWND(hwnd), 35, ctypes.byref(col), 4)
        except Exception:
            pass

    # ---- navigation
    def build_page(self, key):
        if key == "dash":
            return DashboardPage(self.stage, self)
        if key in CATS:
            return CategoryPage(self.stage, self, key)
        page = {"startup": StartupPage, "live": LivePage, "apply": ApplyPage, "restore": RestorePage,
                "search": SearchPage, "system": SystemPage}[key](self.stage, self)
        if hasattr(page, "job") and getattr(self, "_pending_logs", None):
            page.job.add_logs(self._pending_logs)  # pages built later still get the log history
        return page

    def show(self, key):
        if key == self.current:
            return
        if key not in self.pages:
            self.pages[key] = self.build_page(key)
            if self.engine_status is not None:
                self.pages[key].on_status(self.engine_status)
        old = self.pages.get(self.current)
        new = self.pages[key]
        if old:
            old.place_forget()
        off = px(34)
        new.place(x=off, y=0, relwidth=1, relheight=1)
        self.ticker.animate("page", 0.34, lambda e: new.place_configure(x=int(off * (1 - e))))
        self.current = key
        if key in self.sidebar.items:
            self.sidebar.set_active(key)
        else:
            self.sidebar.set_active_none()
        new.on_show()

    def search(self, q):
        if self.current != "search":
            self.show("search")
        self.pages["search"].set_query(q)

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
                try:
                    c.refresh_compat()
                except (tk.TclError, AttributeError):
                    pass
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
        except (KeyError, tk.TclError):
            return
        while w is not None:
            sa = getattr(w, "_scrollarea", None)
            if sa is not None:
                sa.scroll(-e.delta / 120.0 * px(90))
                return
            w = getattr(w, "master", None)

    # ---- selection
    def register_card(self, tid, card):
        self.cards.setdefault(tid, []).append(card)

    def unregister_card(self, tid, card):
        lst = self.cards.get(tid, [])
        if card in lst:
            lst.remove(card)

    def set_selected(self, tid, v, source=None):
        if v:
            tw = get_tweak(tid)
            if tw and not compat(tw)[0]:
                for c in self.cards.get(tid, []):
                    try:
                        c.set_value(False)
                    except tk.TclError:
                        pass
                return
            grp = (tw or {}).get("group")
            for other in list(self.selected):
                if grp and other != tid and (get_tweak(other) or {}).get("group") == grp:
                    self.selected.discard(other)
                    for c in self.cards.get(other, []):
                        try:
                            c.set_value(False)
                        except tk.TclError:
                            pass
            self.selected.add(tid)
        else:
            self.selected.discard(tid)
        for c in self.cards.get(tid, []):
            try:
                c.set_value(v)
            except tk.TclError:
                pass
        self._selection_changed()

    def clear_selection(self):
        for tid in list(self.selected):
            self.set_selected(tid, False)

    def _selection_changed(self):
        self.sidebar.set_badge(len(self.selected))
        for p in self.pages.values():
            p.on_selection()
        if getattr(self, "_save_job", None):
            self.root.after_cancel(self._save_job)
        self._save_job = self.root.after(600, self._save_prefs)

    def set_pref(self, k, v):
        self.ui_prefs[k] = v
        self._save_prefs()

    def _save_prefs(self):
        self.ui_prefs["selected"] = sorted(self.selected)
        save_json(UI_FILE, self.ui_prefs)

    # ---- toasts
    def toast(self, text, kind="info", dur=3.2):
        col = {"ok": OK, "warn": WARN, "err": BAD, "info": ACCENT}.get(kind, ACCENT)
        icon = {"ok": "\uE73E", "warn": "\uE7BA", "err": "\uE783", "info": "\uE946"}.get(kind, "\uE946")
        if self.toast_frame is not None:
            try:
                self.toast_frame.destroy()
            except tk.TclError:
                pass
        f = tk.Frame(self.root, bg=CARD_H, highlightthickness=1, highlightbackground=col)
        tk.Label(f, text=icon, font=self.f_icon_s, bg=CARD_H, fg=col).pack(side="left", padx=(px(14), px(8)),
                                                                           pady=px(12))
        tk.Label(f, text=text, font=self.f_body, bg=CARD_H, fg=TEXT, wraplength=px(340), justify="left").pack(
            side="left", padx=(0, px(16)), pady=px(12))
        self.toast_frame = f
        f.update_idletasks()
        h = f.winfo_reqheight()
        f.place(relx=1.0, rely=1.0, x=-px(22), y=h, anchor="se")
        self.ticker.animate("toast", 0.42, lambda e: f.place_configure(y=int(h - (h + px(22)) * e)), ease=ease_out_back)

        def hide():
            if self.toast_frame is not f:
                return
            self.ticker.animate("toast", 0.3, lambda e: f.place_configure(y=int(-px(22) + (h + px(44)) * e)),
                                ease=lambda t: t * t, done=f.destroy)
        self.root.after(int(dur * 1000), hide)

    # ---- worker + stats
    def _stats_loop(self):
        cpu = CpuMeter()
        while not self.closing:
            try:
                m = memory_status()
                s = {"procs": len(list_processes()), "cpu": cpu.sample(), "mem_pct": m.dwMemoryLoad,
                     "mem_used": m.ullTotalPhys - m.ullAvailPhys, "mem_total": m.ullTotalPhys,
                     "uptime": uptime_seconds()}
                self.stats_q.put(s)
            except Exception:
                pass
            time.sleep(1.5)

    def _drain(self):
        if self.closing:
            return
        try:
            while True:
                s = self.stats_q.get_nowait()
                if "dash" in self.pages:
                    self.pages["dash"].on_stats(s)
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
            if set(applied) != set(self.applied):
                changed = set(applied) ^ set(self.applied)
                self.applied = applied
                for tid in changed:
                    for c in self.cards.get(tid, []):
                        try:
                            c.set_applied(tid in applied)
                        except tk.TclError:
                            pass
            else:
                self.applied = applied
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
            p.on_status(st)

    def _job_finished(self, job):
        verb = "applied" if job["kind"] == "apply" else "reverted"
        kind = "ok" if not job["failed"] else "warn"
        self.toast(f"{job['ok']} item(s) {verb}" + (f", {job['failed']} failed" if job["failed"] else "") +
                   (" \u2014 restart to finish." if job.get("needs_reboot") else "."), kind, 5)
        if job.get("needs_reboot") and "apply" in self.pages:
            self.pages["apply"].show_banner()
        if job.get("needs_reboot") and self.current != "apply" and job["kind"] == "apply":
            self.show("apply")
        if "startup" in self.pages and job["kind"] in ("apply", "revert"):
            self.pages["startup"].refresh()

    def restart_pc(self):
        if messagebox.askyesno(APP_NAME, "Restart your PC now? Save your work in other apps first.",
                               parent=self.root):
            run(["shutdown", "/r", "/t", "5", "/c", "2Dev 2Weeks: restarting to finish optimizations"])
            self.toast("Restarting in 5 seconds\u2026", "info")

    def on_close(self):
        """X / Alt+F4: hide the window, keep running in the background. Launching the app again shows it."""
        self._save_prefs()
        try:
            self.root.withdraw()
        except tk.TclError:
            pass

    def _watch_show_event(self):
        """A second launch sets the show event: bring the hidden window back."""
        try:
            if _show_event and k32.WaitForSingleObject(_show_event, 0) == 0:
                self.root.deiconify()
                if self.root.state() == "iconic":
                    self.root.state("normal")
                self.root.lift()
                self.root.attributes("-topmost", True)
                self.root.after(200, lambda: self.root.attributes("-topmost", False))
                self.root.focus_force()
        except tk.TclError:
            pass
        self.root.after(300, self._watch_show_event)

    def run(self):
        self.root.mainloop()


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
    if tk is None:
        message_box("The UI could not start (tkinter is missing from this build).", APP_NAME, 0x10)
        return
    close_winproc()
    try:
        App().run()
    finally:
        release_ui_mutex()
    os._exit(0)  # window closed: end this process for real so nothing lingers and blocks the next launch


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


# Runs whether launched directly (python 2dev2weeks.py / PyInstaller) or exec()'d by a loader.
if (__name__ in ("__main__", "builtins") or "__file__" not in globals()) and not globals().get("_2D2W_NO_AUTORUN"):
    _entry()
