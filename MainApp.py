# -*- coding: utf-8 -*-
"""
2Dev 2Weeks - PC Tweaker
========================
Single-file Windows optimizer focused on Fortnite: fewer processes, lower latency, snappier PC.

How the process model works
---------------------------
  (no args) / --ui   UI mode. Elevates (UAC), makes sure the background ENGINE process is running,
                     then shows the window. Closing the window never stops the engine.
  --engine           Background engine. A separate, detached process that does the real work:
                     applies / reverts tweaks and runs the Live Booster. Survives the UI closing.
  --startup          Used by the logon task. NEVER shows UI. Starts the engine only if a Live Booster
                     feature is enabled, otherwise exits immediately.

Startup policy: the UI never opens from a startup launch (--startup, Task Scheduler, Userinit). If the user opens
the app in the first 2 minutes after boot, a "Please Wait 2 min" popup shows instead of the UI.
Before the UI opens, any running winProc.exe is closed. Only one UI window can exist at a time.

Loader notes (code pulled from your server and exec'd inside the EXE)
---------------------------------------------------------------------
* Everything lives in this one file and only uses the standard library.
* The engine is started by re-running the same EXE with "--engine", so your loader must pass
  sys.argv through unchanged (it normally does).
* Bump VERSION when you push new code: the UI restarts an engine that runs an older version
  (only when no job is running).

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
except Exception:  # engine mode does not need tkinter
    tk = None

# ============================================================================
#  Constants
# ============================================================================
APP_NAME = "2Dev 2Weeks"
APP_ID = "2Dev2Weeks"
VERSION = "1.0.0"
WINDOW_TITLE = "2Dev 2Weeks \u2014 PC Tweaker"
ENGINE_HOST = "127.0.0.1"
ENGINE_PORT = 47821
ROLE_ENV = "_2D2W_ROLE"  # set to "engine" on the engine child process (see clean_child_env)
TASK_NAME = "2Dev2Weeks Engine"
FN_EXE = "FortniteClient-Win64-Shipping.exe"

DATA_DIR = os.path.join(os.environ.get("ProgramData") or r"C:\ProgramData", APP_ID)
STATE_FILE = os.path.join(DATA_DIR, "state.json")
BACKUP_FILE = os.path.join(DATA_DIR, "backup.json")
LOG_FILE = os.path.join(DATA_DIR, "engine.log")
UI_FILE = os.path.join(DATA_DIR, "ui.json")
CRASH_FILE = os.path.join(DATA_DIR, "crash.log")

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000

HIGH_PRIORITY = 0x80
ABOVE_NORMAL_PRIORITY = 0x8000
NORMAL_PRIORITY = 0x20
BELOW_NORMAL_PRIORITY = 0x4000

LIVE_KEYS = ("timer", "fn_boost", "bg_deprio", "standby")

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


# ---------------------------------------------------------------------------
#  Self-launching helpers (work for PyInstaller / Nuitka EXEs, plain .py, and exec'd loaders)
# ---------------------------------------------------------------------------
def self_command(extra):
    exe = sys.executable
    argv0 = sys.argv[0] if sys.argv else ""
    argv0_exe = bool(argv0 and argv0.lower().endswith(".exe") and os.path.isfile(argv0)
                     and not os.path.basename(argv0).lower().startswith("python"))
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        # Nuitka onefile: sys.executable is the unpacked copy in %TEMP%; argv[0] is the real EXE.
        return [os.path.abspath(argv0) if argv0_exe else exe] + list(extra)
    base = os.path.basename(exe).lower()
    if argv0_exe:
        return [os.path.abspath(argv0)] + list(extra)
    script = globals().get("__file__")
    if not (script and os.path.isfile(script)):
        script = argv0 if argv0 and os.path.isfile(argv0) else None
    if script and base.startswith("python"):
        return [exe, os.path.abspath(script)] + list(extra)
    return [exe] + list(extra)


def clean_child_env(role=None):
    """PyInstaller onefile children must not reuse the parent's temp extraction folder."""
    env = dict(os.environ)
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    for k in list(env):
        if k.startswith("_PYI_") or k in ("_MEIPASS2", "_MEIPASS"):
            env.pop(k, None)
    env.pop(ROLE_ENV, None)
    if role:
        # Loaders don't always pass sys.argv through to the exec'd code, so the role also travels
        # in the environment. Without this the child sees no "--engine", acts like a 2nd UI and exits.
        env[ROLE_ENV] = role
    return env


def spawn_detached(extra):
    cmd = self_command(extra)
    role = "engine" if "--engine" in extra else None
    base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
    cwd = os.path.dirname(cmd[0]) or None
    for flags in (base | CREATE_BREAKAWAY_FROM_JOB, base):
        try:
            subprocess.Popen(cmd, creationflags=flags, close_fds=True, cwd=cwd, env=clean_child_env(role),
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        except OSError:
            continue
    return False


def relaunch_elevated(extra):
    cmd = self_command(extra)
    os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    for k in list(os.environ):
        if k.startswith("_PYI_") or k == "_MEIPASS2":
            os.environ.pop(k, None)
    params = subprocess.list2cmdline(cmd[1:])
    r = sh32.ShellExecuteW(None, "runas", cmd[0], params, os.path.dirname(cmd[0]) or None, 1)
    return bool(r) and r > 32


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


def ancestor_names():
    procs = {p[0]: (p[1], p[2].lower()) for p in list_processes()}
    me = procs.get(os.getpid())
    if not me:
        return []
    my_name = me[1]
    names, pid, seen = [], me[0], set()
    while pid and pid in procs and pid not in seen and len(names) < 6:
        seen.add(pid)
        ppid, name = procs[pid]
        names.append(name)
        pid = ppid
    return [n for n in names if n != my_name]  # skip onefile bootloader copies of ourselves


def launched_at_startup(args):
    """True when we were started by Windows at logon rather than by the user."""
    if "--startup" in args or "/startup" in args:
        return True
    try:
        chain = ancestor_names()
        parent = chain[0] if chain else ""
        if parent in ("taskeng.exe", "taskhostw.exe", "svchost.exe", "services.exe", "userinit.exe", "runonce.exe"):
            return True  # Task Scheduler / service / Run key launch - a user double-click never looks like this
    except Exception:
        pass
    return False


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
    "cleanup": ("Cleanup", "One-time cleanups. They run when you press Apply and are not tracked as reversible changes."),
}


def T(tid, cat, title, desc, ops, tags=("common",), reboot=False, rec=False, warn=None, oneshot=False):
    TWEAKS[tid] = dict(id=tid, cat=cat, title=title, desc=desc, ops=ops, tags=tuple(tags), reboot=reboot,
                       rec=rec, warn=warn, oneshot=oneshot)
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
                reboot=True, rec=False, warn=None, oneshot=False)


def get_tweak(tid):
    if tid in TWEAKS:
        return TWEAKS[tid]
    if isinstance(tid, str) and tid.startswith("startup|"):
        return make_startup_tweak(tid)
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


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>2Dev 2Weeks background engine (Live Booster)</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId><Delay>PT15S</Delay></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType>
    <RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled><Hidden>false</Hidden><RunOnlyIfIdle>false</RunOnlyIfIdle><WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>{args}</Arguments>
    <WorkingDirectory>{cwd}</WorkingDirectory></Exec></Actions>
</Task>
"""


def startup_task_exists():
    rc, _ = run(["schtasks", "/Query", "/TN", TASK_NAME])
    return rc == 0


def set_startup_task(on):
    if not on:
        rc, out = run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])
        return rc == 0 or not startup_task_exists()
    from xml.sax.saxutils import escape
    cmd = self_command(["--startup"])
    user = (os.environ.get("USERDOMAIN", "") + "\\" + os.environ.get("USERNAME", "")).strip("\\")
    xml = TASK_XML.format(user=escape(user), exe=escape(cmd[0]), args=escape(subprocess.list2cmdline(cmd[1:])),
                          cwd=escape(os.path.dirname(cmd[0])))
    path = os.path.join(DATA_DIR, "task.xml")
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(path, "w", encoding="utf-16") as f:
            f.write(xml)
        rc, out = run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", path, "/F"])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass
    return rc == 0


# ============================================================================
#  ENGINE  (detached background process)
# ============================================================================
class Engine:
    def __init__(self, startup=False):
        self.startup = startup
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
        self.task_on = None
        self.sock = None

    # ---- logging / persistence
    def log(self, level, msg):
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
        with self.lock:
            save_json(STATE_FILE, self.state)
            save_json(BACKUP_FILE, self.backups)

    # ---- lifecycle
    def bind(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        except (AttributeError, OSError):
            pass
        try:
            s.bind((ENGINE_HOST, ENGINE_PORT))
            s.listen(16)
            s.settimeout(1.0)
        except OSError:
            s.close()
            return False  # another engine already owns the port
        self.sock = s
        return True

    def run(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        for priv in ("SeProfileSingleProcessPrivilege", "SeIncreaseQuotaPrivilege", "SeDebugPrivilege"):
            enable_privilege(priv)
        self.log("info", f"Engine {VERSION} started (pid {os.getpid()}, admin={is_admin()}, startup={self.startup})")
        self.task_on = startup_task_exists()
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        while not self.stop_evt.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()
        self._cleanup_live()
        try:
            self.sock.close()
        except OSError:
            pass
        self.log("info", "Engine stopped")

    def stop(self):
        self.stop_evt.set()

    def _client(self, conn):
        try:
            conn.settimeout(10)
            buf = b""
            while b"\n" not in buf and len(buf) < 1_000_000:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
            req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8") or "{}")
            try:
                res = self.handle(req)
            except Exception as ex:
                res = {"ok": False, "error": str(ex)}
            conn.sendall(json.dumps(res).encode("utf-8") + b"\n")
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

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
        if cmd == "startup_task":
            ok = set_startup_task(bool(req.get("value")))
            self.task_on = startup_task_exists()
            self.log("ok" if ok else "err", f"Run at Windows startup: {'enabled' if self.task_on else 'disabled'}")
            return {"ok": ok, "value": self.task_on}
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
        if cmd == "shutdown":
            if self.job and self.job.get("state") == "running":
                return {"ok": False, "error": "A job is still running."}
            threading.Timer(0.3, self.stop).start()
            return {"ok": True}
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
                    "startup_task": bool(self.task_on),
                    "live_info": {"timer_ms": cur_ms, "timer_on": self.timer_on, "fortnite": self.fn_running,
                                  "purges": self.purges, "boosted": len(self.boosted), "deprio": len(self.deprio)}}

    # ---- jobs (apply / revert) run in their own thread: closing the UI never interrupts them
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
        try:
            self.log("info", f"=== {'Applying' if kind == 'apply' else 'Reverting'} {len(ids)} item(s) ===")
            if kind == "apply" and opts.get("restore_point"):
                job["current"] = "Creating a System Restore point"
                self.log("info", "Creating a System Restore point (can take a minute)...")
                ok, msg = create_restore_point()
                self.log("ok" if ok else "warn", msg)
            for tid in ids:
                tw = get_tweak(tid)
                job["current"] = tw["title"]
                self.log("info", ("Applying: " if kind == "apply" else "Reverting: ") + tw["title"])
                try:
                    res = self._apply_one(tw) if kind == "apply" else self._revert_one(tw)
                except Exception as ex:
                    res = "failed"
                    self.log("err", f"  failed: {ex}")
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
            job["current"] = ""
            job["finished"] = time.time()
            job["state"] = "done"
            self.log("ok" if not job["failed"] else "warn",
                     f"=== Finished: {job['ok']} done, {job['skipped']} skipped, {job['failed']} failed ===")

    def _apply_one(self, tw):
        try:
            entries, ok, fail = apply_ops(tw["ops"], self.log)
        except Skip as s:
            self.log("warn", f"  skipped - {s}")
            return "skipped"
        if ok == 0 and fail > 0:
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
        if not (live.get("fn_boost") or live.get("bg_deprio") or live.get("standby")):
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


def run_engine(startup=False):
    os.makedirs(DATA_DIR, exist_ok=True)
    if startup:
        st = load_json(STATE_FILE, {})
        if not any(st.get("live", {}).values()):
            return  # nothing to keep alive at logon
    eng = Engine(startup)
    if not eng.bind():
        return
    eng.run()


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
}

NAV = [("dash", "Dashboard", "\uE80F"), "OPTIMIZE",
       ("fortnite", "Fortnite", "\uE7FC"), ("power", "Power & CPU", "\uE7E8"),
       ("procs", "Processes & Services", "\uE9D9"), ("network", "Network & Latency", "\uE774"),
       ("visual", "Visuals & Input", "\uE790"), ("privacy", "Privacy & Background", "\uE72E"),
       ("cleanup", "Cleanup", "\uE74D"), ("startup", "Startup Apps", "\uE768"), "BOOST",
       ("live", "Live Booster", "\uE945"), "FINISH",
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
        kinds += [k for k in tw.get("tags", ()) if k in CHIPS and k != "common"]
        if tw.get("oneshot"):
            kinds.append("oneshot")
        if tw.get("reboot") and not tw.get("oneshot"):
            kinds.append("reboot")
        if extra_chip:
            kinds.append(extra_chip)
        for k in kinds:
            chip(chips, k, CARD).pack(side="left", padx=(0, px(5)))
        self.applied_chip = chip(chips, "applied", CARD)
        self.desc = tk.Label(body, text=tw["desc"], bg=CARD, fg=MUTED, font=app.f_body, anchor="w", justify="left")
        self.desc.pack(fill="x", pady=(px(3), 0))
        widgets = [right, body, row, self.title, chips, self.desc]
        if tw.get("warn"):
            self.warn = tk.Label(body, text="\u26A0  " + tw["warn"], bg=CARD, fg=WARN, font=app.f_small, anchor="w",
                                 justify="left")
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
                ("Fortnite", app.fortnite or "Not found"), ("Engine", "Connecting\u2026"),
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
            if TWEAKS[tid].get("rec") and tid not in self.app.selected:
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
            self.sys_vals["Engine"].configure(
                text=f"Running (pid {st['pid']}, v{st['version']})" + ("" if st.get("admin") else "  \u2014  NOT ADMIN"),
                fg=OK if st.get("admin") else WARN)
        else:
            self.sys_vals["Engine"].configure(text="Offline", fg=BAD)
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
                         "Review your selection and apply everything in one go. The work runs in the background engine, "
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
            self.app.toast("The background engine is offline. Start it from Live Booster.", "err")
            return
        self.apply_btn.set_enabled(False)

        def done(res):
            self.apply_btn.set_enabled(True)
            if res and res.get("ok"):
                self.app.toast(f"Applying {len(ids)} optimizations\u2026", "info")
                self.app.clear_selection()
            else:
                self.app.toast((res or {}).get("error", "Engine did not respond."), "err")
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
        self.summary.configure(text=(f"{n} item(s) will be applied. {reboot} of them need a restart to take effect.\n"
                                     "Originals are saved so you can revert any of them later.")
                               if n else "Nothing selected yet. Pick optimizations from the sections on the left.")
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
                name = CATS.get(cat, ("Startup Apps",))[0]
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
            tk.Label(row, text=tw["title"], bg=CARD, fg=TEXT, font=self.app.f_body, anchor="w").pack(
                side="left", fill="x", expand=True)
        self.list.to_top()


class RestorePage(Page):
    def __init__(self, parent, app):
        super().__init__(parent, app, "Restore",
                         "Every applied optimization saved the original setting first. Revert one, or everything.")
        self.rev_all = Btn(self.head_right, app, "Revert everything", self._revert_all, kind="danger", height=34,
                           icon="\uE777")
        self.rev_all.pack(side="left")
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
            t2 = tk.Label(info, text=f"{CATS.get(tw['cat'], ('Startup Apps',))[0]}  \u00b7  applied {when}", bg=CARD,
                          fg=MUTED, font=self.app.f_small, anchor="w")
            t2.pack(fill="x")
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
            self.app.toast("The background engine is offline.", "err")
            return

        def done(res):
            if res and res.get("ok"):
                self.app.toast(f"Reverting {len(ids)} item(s)\u2026", "info")
            else:
                self.app.toast((res or {}).get("error", "Engine did not respond."), "err")
        self.app.link.call_async("revert", done, ids=ids)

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
         "Holds Windows' system timer at its finest resolution while the engine runs. Sleep() calls in games and drivers "
         "wake up on time, which smooths frame pacing and input. Released instantly when turned off."),
        ("fn_boost", "Fortnite priority booster",
         "Watches for FortniteClient-Win64-Shipping.exe and raises it to High priority the moment it starts."),
        ("bg_deprio", "Background de-prioritizer",
         "While Fortnite runs, known background apps (OneDrive, Teams, Steam/Epic web helpers, Widgets...) drop to "
         "Below Normal priority. Restored automatically when you close the game."),
        ("standby", "Smart standby-memory cleaner",
         "While Fortnite runs, empties the standby list when free RAM drops under 1 GB - prevents the stutter "
         "spikes Windows' cache can cause on 8-16 GB systems."),
    ]

    def __init__(self, parent, app):
        super().__init__(parent, app, "Live Booster",
                         "Real-time boosts run by the background engine. These apply instantly - no restart needed - "
                         "and keep working after you close this window.")
        self.area = ScrollArea(self, app)
        self.area.pack(fill="both", expand=True, padx=(px(34), px(18)), pady=(0, px(16)))
        inner = self.area.inner
        self.toggles, self.infos = {}, {}
        for key, title, desc in self.FEATURES:
            self._card(inner, key, title, desc)
        self._card(inner, "_startup", "Run the engine at Windows startup",
                   "Registers a logon task so the Live Booster is active after every reboot. It runs silently - the "
                   "window never opens on startup.")
        tk.Label(inner, text="QUICK ACTIONS", bg=BG, fg=DIM, font=app.f_chip, anchor="w").pack(
            fill="x", pady=(px(16), px(8)))
        acts = tk.Frame(inner, bg=BG)
        acts.pack(fill="x")
        Btn(acts, app, "Launch Fortnite", self._launch, kind="primary", icon="\uE768").pack(side="left")
        Btn(acts, app, "Free standby RAM", lambda: self._action("purge_standby", "Standby memory released"),
            kind="ghost", icon="\uE9D9").pack(side="left", padx=(px(8), 0))
        Btn(acts, app, "Flush DNS", lambda: self._action("flush_dns", "DNS cache flushed"), kind="ghost",
            icon="\uE774").pack(side="left", padx=(px(8), 0))
        self.eng_btn = Btn(acts, app, "Stop engine", self._engine_toggle, kind="danger", icon="\uE7E8")
        self.eng_btn.pack(side="right", padx=(0, px(10)))
        self._eng_online = True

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
            self.app.toast("The background engine is offline.", "err")
            return
        self._pending = time.time()

        def done(res):
            if not (res and res.get("ok")):
                tg.set(not v)
                self.app.toast((res or {}).get("error", "Engine did not respond."), "err")
            else:
                self.app.toast(("Enabled: " if v else "Disabled: ") +
                               dict((k, t) for k, t, _ in self.FEATURES).get(key, "run at startup"), "ok" if v else "info")
        if key == "_startup":
            self.app.link.call_async("startup_task", done, value=v, timeout=30)
        else:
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

    def _engine_toggle(self):
        if self.app.engine_online:
            if messagebox.askyesno(APP_NAME, "Stop the background engine? Live Booster features pause until it is "
                                             "started again.", parent=self.app.root):
                self.app.link.call_async("shutdown", lambda r: self.app.toast(
                    "Engine stopped." if r and r.get("ok") else (r or {}).get("error", "Failed."),
                    "info" if r and r.get("ok") else "err"))
        else:
            self.app.toast("Starting engine\u2026", "info")
            self.app.link.ensure_async()

    def on_status(self, st):
        online = bool(st)
        if online != self._eng_online:
            self._eng_online = online
            self.eng_btn.kind = "danger" if online else "primary"
            self.eng_btn.set_text("Stop engine" if online else "Start engine")
            self.eng_btn._paint()
        if not st or time.time() - getattr(self, "_pending", 0) < 1.5:
            return
        live, li = st.get("live", {}), st.get("live_info", {})
        for k in LIVE_KEYS:
            if self.toggles[k].value != bool(live.get(k)):
                self.toggles[k].set(bool(live.get(k)))
        if self.toggles["_startup"].value != bool(st.get("startup_task")):
            self.toggles["_startup"].set(bool(st.get("startup_task")))
        self.infos["timer"].configure(text=f"current {li.get('timer_ms', 0):.2f} ms")
        fn = li.get("fortnite")
        self.infos["fn_boost"].configure(text="Fortnite running" if fn else "Fortnite not running",
                                         fg=OK if fn else DIM)
        self.infos["bg_deprio"].configure(text=f"{li.get('deprio', 0)} apps lowered" if fn else "", fg=ACCENT)
        self.infos["standby"].configure(text=f"{li.get('purges', 0)} purges this session")
        self.infos["_startup"].configure(text="task registered" if st.get("startup_task") else "", fg=OK)


class Sidebar(tk.Canvas if tk else object):
    def __init__(self, parent, app):
        self.app = app
        self.Wd = px(240)
        super().__init__(parent, width=self.Wd, bg=SIDEBAR, highlightthickness=0, bd=0)
        w = self.Wd
        self.bolts = draw_logo(self, app, w / 2, px(22), 23, SIDEBAR)
        self.items, self.order = {}, []
        y = px(128)
        pending_text = []
        for entry in NAV:
            if isinstance(entry, str):
                pending_text.append(("sec", entry, y))
                y += px(26)
                continue
            key, label, icon = entry
            h = px(34)
            hov = round_rect(self, px(12), y, w - px(12), y + h, px(9), fill=SIDEBAR, outline="")
            self.items[key] = {"y": y, "h": h, "hov": hov, "t": 0.0, "a": 0.0, "label": label, "icon": icon}
            self.order.append(key)
            y += h + px(2)
        self.act = round_rect(self, px(12), 0, w - px(12), px(38), px(9), fill=NAV_ACTIVE, outline="")
        self.bar = round_rect(self, px(12), 0, px(15), px(20), px(2), fill=ACCENT, outline="")
        self.itemconfigure(self.act, state="hidden")
        self.itemconfigure(self.bar, state="hidden")
        for kind, text, yy in pending_text:
            self.create_text(px(26), yy + px(15), text=text, anchor="w", font=app.f_section, fill=DIM)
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
        self.st_tx = self.create_text(0, 0, text="Connecting to engine\u2026", font=app.f_small, fill=MUTED, anchor="w")
        self.st_sub = self.create_text(0, 0, text=f"v{VERSION}", font=app.f_small, fill=DIM, anchor="w")
        self.online = None
        self.bind("<Configure>", self._layout)
        self.bind("<Motion>", self._motion)
        self.bind("<Leave>", lambda e: self._set_hover(None))
        self.bind("<Button-1>", self._click)
        self.dot_col = OK
        self._ambient()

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
            txt = "Engine running" + ("" if st.get("admin") else " (not admin)")
            sub = f"pid {st['pid']}  \u00b7  v{VERSION}"
            col = OK if st.get("admin") else WARN
        else:
            txt, sub, col = "Engine offline", f"v{VERSION}", BAD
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


class EngineLink:
    """Talks to the engine over localhost. All network work happens off the UI thread."""

    def __init__(self, app):
        self.app = app
        self.q = queue.Queue()
        self.log_seq = 0
        self.ensuring = False

    @staticmethod
    def call(cmd, timeout=4, **kw):
        try:
            with socket.create_connection((ENGINE_HOST, ENGINE_PORT), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(json.dumps(dict(kw, cmd=cmd)).encode("utf-8") + b"\n")
                buf = b""
                while b"\n" not in buf:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                return json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
        except Exception:
            return None

    def call_async(self, cmd, cb=None, timeout=6, **kw):
        def work():
            res = self.call(cmd, timeout=timeout, **kw)
            if cb:
                self.q.put(("cb", cb, res))
        threading.Thread(target=work, daemon=True).start()

    def ensure(self):
        if self.ensuring:
            return
        self.ensuring = True
        try:
            p = self.call("ping", timeout=1.5)
            if p and p.get("version") != VERSION:
                st = self.call("status") or {}
                if not (st.get("job") and st["job"].get("state") == "running"):
                    self.call("shutdown")
                    time.sleep(1.5)
                    p = None
            if not p:
                self.q.put(("note", "Starting background engine\u2026"))
                if not spawn_detached(["--engine"]):
                    self.q.put(("note_err", "Could not start the engine process."))
                    return
                for _ in range(80):
                    time.sleep(0.5)
                    if self.call("ping", timeout=1):
                        break
                else:
                    self.q.put(("note_err", "The engine did not start. Use Start engine in Live Booster to retry."))
        finally:
            self.ensuring = False

    def ensure_async(self):
        threading.Thread(target=self.ensure, daemon=True).start()

    def start(self):
        def loop():
            self.ensure()
            while not self.app.closing:
                st = self.call("status", timeout=2)
                logs = []
                if st:
                    if st.get("log_seq", 0) < self.log_seq:
                        self.log_seq = 0  # engine restarted
                    if st.get("log_seq", 0) > self.log_seq:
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
        self.link = EngineLink(self)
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
        threading.Thread(target=self._stats_loop, daemon=True).start()
        root.after(100, self._drain)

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
        page = {"startup": StartupPage, "live": LivePage, "apply": ApplyPage, "restore": RestorePage}[key](self.stage,
                                                                                                          self)
        if key in ("apply", "restore") and getattr(self, "_pending_logs", None):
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
        self.sidebar.set_active(key)
        new.on_show()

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

    # ---- engine + stats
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
                for key in ("apply", "restore"):
                    if key in self.pages:
                        self.pages[key].job.show_job(job)
                prev = self.last_job
                if prev and prev.get("id") == job["id"] and prev.get("state") == "running" and job["state"] == "done":
                    self._job_finished(job)
                elif self.first_status and job["state"] == "running":
                    self.toast("A job is still running in the background engine.", "info")
                self.last_job = job
            self.first_status = False
        for key in ("apply", "restore"):
            if key in self.pages and logs:
                self.pages[key].job.add_logs(logs)
        if logs and not any(k in self.pages for k in ("apply", "restore")):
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
        self.closing = True
        self._save_prefs()
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def run(self):
        self.root.mainloop()


APP = None


def ui_single_instance():
    """Only one window at a time - a second launch just brings the first window forward."""
    global _ui_mutex
    _ui_mutex = k32.CreateMutexW(None, False, "Local\\2Dev2Weeks_UI")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        for _ in range(30):  # the other window may still be starting up
            hwnd = u32.FindWindowW(None, WINDOW_TITLE)
            if hwnd:
                u32.ShowWindow(hwnd, 9)
                u32.SetForegroundWindow(hwnd)
                break
            time.sleep(0.3)
        return False  # never show a second UI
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


# ============================================================================
#  Entry point
# ============================================================================
def main():
    if not IS_WINDOWS:
        print("2Dev 2Weeks runs on Windows only.")
        return
    args = [a.lower() for a in sys.argv[1:]]
    if os.environ.pop(ROLE_ENV, "") == "engine" and "--engine" not in args:
        args.append("--engine")  # loader dropped our arguments; the environment still says "engine"
    if "--engine" in args:
        globals()["_2D2W_IS_ENGINE"] = True
        hide_console(False)
        run_engine(startup=False)
        return
    if "--ui" not in args and launched_at_startup(args):
        hide_console(False)  # started with Windows: engine only, no UI, ever
        run_engine(startup=True)
        return
    if "--ui" not in args and uptime_seconds() < 120:
        message_box("Please Wait 2 min before Opening the App", APP_NAME, 0x30)
        return
    if not is_admin() and "--no-elevate" not in args:
        if relaunch_elevated([a for a in sys.argv[1:] if a.lower() != "--ui"] + ["--ui"]):
            return
        message_box("2Dev 2Weeks needs administrator rights to optimize Windows.\n\n"
                    "Please run it again and accept the Windows prompt.", APP_NAME, 0x30)
        return
    hide_console(True)
    if tk is None:
        message_box("The UI could not start (tkinter is missing from this build).", APP_NAME, 0x10)
        return
    close_winproc()
    if not ui_single_instance():
        return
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
        if not globals().get("_2D2W_IS_ENGINE") and "--engine" not in [a.lower() for a in sys.argv[1:]]:
            message_box("2Dev 2Weeks hit an unexpected error.\n\nDetails were saved to:\n" + CRASH_FILE, APP_NAME, 0x10)


# Runs whether launched directly (python 2dev2weeks.py / PyInstaller) or exec()'d by a loader.
if (__name__ in ("__main__", "builtins") or "__file__" not in globals()) and not globals().get("_2D2W_NO_AUTORUN"):
    _entry()
