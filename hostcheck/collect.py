"""Windows 只读采集：把注册表、计划任务 XML、进程快照、服务、浏览器配置等原始事实组装为快照字典。

移植自 Go 版 internal/collect/collect_windows.go 与 internal/winapi/winapi_windows.go。
全部为只读调用：不写注册表、不结束进程、不修改系统配置、不访问网络。
"""
import base64
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import os
import platform
import socket
import struct
import subprocess
import time
import winreg

from . import engine

# 体检程序内部只读 PowerShell 探针的 -EncodedCommand 载荷，用于从进程列表中排除自身
INTERNAL_PROBE_TOKENS = []
SCRIPT_HOST_NET = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe",
}

WOW64 = winreg.KEY_WOW64_64KEY
WOW32 = winreg.KEY_WOW64_32KEY
HKLM = winreg.HKEY_LOCAL_MACHINE
HKCU = winreg.HKEY_CURRENT_USER

REG_SZ = winreg.REG_SZ
REG_EXPAND_SZ = winreg.REG_EXPAND_SZ
REG_DWORD = winreg.REG_DWORD

SIG_VALID = 0
SIG_UNTRUSTED = 1
SIG_INVALID = 2


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WinTrustFileInfo(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("filePath", ctypes.c_wchar_p),
        ("hFile", ctypes.c_void_p),
        ("knownSubject", ctypes.c_void_p),
    ]


class _WinTrustData(ctypes.Structure):
    _fields_ = [
        ("cbStruct", ctypes.c_uint32),
        ("policyCallbackData", ctypes.c_void_p),
        ("sipClientData", ctypes.c_void_p),
        ("uiChoice", ctypes.c_uint32),
        ("revocationChecks", ctypes.c_uint32),
        ("unionChoice", ctypes.c_uint32),
        ("pFile", ctypes.c_void_p),
        ("stateAction", ctypes.c_uint32),
        ("hWVTStateData", ctypes.c_void_p),
        ("urlReference", ctypes.c_wchar_p),
        ("provFlags", ctypes.c_uint32),
        ("uiContext", ctypes.c_uint32),
        ("pSignatureSettings", ctypes.c_void_p),
    ]


# WINTRUST_ACTION_GENERIC_VERIFY_V2
_VERIFY_V2_GUID = _GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))


def _load_wintrust():
    dll = ctypes.WinDLL("wintrust", use_last_error=True)
    fn = dll.WinVerifyTrust
    fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    fn.restype = ctypes.c_long
    return fn


def _load_netapi():
    dll = ctypes.WinDLL("netapi32", use_last_error=True)
    fn = dll.NetLocalGroupGetMembers
    fn.argtypes = [
        ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    fn.restype = ctypes.c_uint32
    free = dll.NetApiBufferFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_uint32
    return fn, free


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", wt.LONG),
        ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wt.DWORD), ("dwLocalAddr", wt.DWORD), ("dwLocalPort", wt.DWORD),
        ("dwRemoteAddr", wt.DWORD), ("dwRemotePort", wt.DWORD), ("dwOwningPid", wt.DWORD),
    ]


class _MIB_TCP6ROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("ucLocalAddr", ctypes.c_ubyte * 16), ("dwLocalScopeId", wt.DWORD),
        ("dwLocalPort", wt.DWORD), ("ucRemoteAddr", ctypes.c_ubyte * 16),
        ("dwRemoteScopeId", wt.DWORD), ("dwRemotePort", wt.DWORD),
        ("dwState", wt.DWORD), ("dwOwningPid", wt.DWORD),
    ]


# ---------- 基础 WinAPI 封装 ----------


def expand_env(s):
    if not s or "%" not in s:
        return s
    return os.path.expandvars(s)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def list_processes():
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
        k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.Process32FirstW.restype = wt.BOOL
        k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.Process32NextW.restype = wt.BOOL
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        k32.CloseHandle.restype = wt.BOOL
    except Exception:
        return []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    out = []
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        r = k32.Process32FirstW(snap, ctypes.byref(pe))
        while r:
            if pe.szExeFile:
                out.append(pe.szExeFile)
            r = k32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        k32.CloseHandle(snap)
    return out


def verify_file(path):
    """调用 WinVerifyTrust 核验文件数字签名，不联网（关闭吊销检查）。"""
    try:
        fn = _load_wintrust()
    except Exception:
        return SIG_INVALID
    p = ctypes.c_wchar_p(path)
    fi = _WinTrustFileInfo()
    fi.cbStruct = ctypes.sizeof(_WinTrustFileInfo)
    fi.filePath = p
    wd = _WinTrustData()
    wd.cbStruct = ctypes.sizeof(_WinTrustData)
    wd.uiChoice = 2           # WTD_UI_NONE
    wd.revocationChecks = 0   # WTD_REVOKE_NONE
    wd.unionChoice = 1        # WTD_CHOICE_FILE
    wd.pFile = ctypes.cast(ctypes.pointer(fi), ctypes.c_void_p)
    wd.stateAction = 1        # WTD_STATEACTION_VERIFY
    res = fn(None, ctypes.byref(_VERIFY_V2_GUID), ctypes.byref(wd))
    wd.stateAction = 2        # WTD_STATEACTION_CLOSE
    try:
        fn(None, ctypes.byref(_VERIFY_V2_GUID), ctypes.byref(wd))
    except Exception:
        pass
    u = ctypes.c_uint32(res & 0xFFFFFFFF).value
    if u == 0:
        return SIG_VALID
    if u in (0x800B0109, 0x800B010A, 0x80092003, 0x800B0111):
        return SIG_UNTRUSTED
    return SIG_INVALID


def local_admins():
    """枚举本地 Administrators 组成员，返回 ([(domain, name)], ok)。"""
    try:
        fn, free = _load_netapi()
    except Exception as exc:
        return [], False, str(exc)
    accounts = []
    resume = ctypes.c_void_p(0)
    err_text = ""
    try:
        for _ in range(32):
            buf = ctypes.c_void_p(0)
            read = ctypes.c_uint32(0)
            total = ctypes.c_uint32(0)
            status = fn(None, "Administrators", 3, ctypes.byref(buf), 0xFFFFFFFF,
                        ctypes.byref(read), ctypes.byref(total), ctypes.byref(resume))
            if status not in (0, 234):  # ERROR_SUCCESS / ERROR_MORE_DATA
                err_text = "NetLocalGroupGetMembers 返回错误码 %d" % status
                if buf.value:
                    free(buf)
                return accounts, False, err_text
            if not buf.value:
                break
            if read.value > 0:
                arr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_wchar_p))
                for i in range(read.value):
                    full = arr[i] or ""
                    if "\\" in full:
                        dom, nm = full.split("\\", 1)
                    else:
                        dom, nm = "", full
                    accounts.append((dom, nm))
            free(buf)
            if status == 0:
                break
        return accounts, True, ""
    except Exception as exc:
        return accounts, False, str(exc)


# ---------- 注册表读取 ----------


def _open_key(root, path, wow=WOW64):
    return winreg.OpenKey(root, path, 0, winreg.KEY_READ | wow)


def _decode_str(val, typ):
    if typ == REG_EXPAND_SZ and isinstance(val, str):
        return expand_env(val)
    return val


def reg_get_string(root, path, name, wow=WOW64):
    """读取字符串值，返回 (value, ok)。"""
    try:
        with _open_key(root, path, wow) as k:
            v, t = winreg.QueryValueEx(k, name)
            if isinstance(v, str):
                return _decode_str(v, t), True
            return "", False
    except OSError:
        return "", False


def reg_get_dword(root, path, name, wow=WOW64):
    """读取 DWORD 值，返回 (value, ok)。"""
    try:
        with _open_key(root, path, wow) as k:
            v, t = winreg.QueryValueEx(k, name)
            if isinstance(v, int):
                return int(v) & 0xFFFFFFFF, True
            return 0, False
    except OSError:
        return 0, False


def _enum_values(key):
    """枚举键下全部值，返回 [(name, value, type)]。"""
    out = []
    i = 0
    while i < 100000:
        try:
            name, val, typ = winreg.EnumValue(key, i)
        except OSError:
            break
        out.append((name, val, typ))
        i += 1
    return out


def _enum_subkeys(key):
    out = []
    i = 0
    while i < 100000:
        try:
            out.append(winreg.EnumKey(key, i))
        except OSError:
            break
        i += 1
    return out


# ---------- 采集器 ----------


class Collector:
    def __init__(self):
        self.snap = {"warnings": []}
        self.sig_cache = {}
        self.sysroot = os.environ.get("SystemRoot") or r"C:\Windows"

    def warn(self, msg):
        self.snap["warnings"].append(msg)

    # ----- 签名（带缓存）-----
    def signature_of(self, path):
        """返回 (exists, signature)。"""
        path = (path or "").strip()
        if not path:
            return False, "unknown"
        if path in self.sig_cache:
            sig = self.sig_cache[path]
            return sig != "missing", sig
        if not os.path.isfile(path):
            self.sig_cache[path] = "missing"
            return False, "missing"
        ext = os.path.splitext(path)[1].lower()
        if ext in (".exe", ".dll", ".sys", ".com", ".scr", ".ocx", ".cpl", ".msi"):
            r = verify_file(path)
            res = {SIG_VALID: "valid", SIG_UNTRUSTED: "untrusted"}.get(r, "unsigned")
        else:
            res = "unsigned"
        self.sig_cache[path] = res
        return True, res

    # ----- 基础信息 -----
    def collect_os(self):
        nt = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        product, _ = reg_get_string(HKLM, nt, "ProductName", WOW64)
        display, _ = reg_get_string(HKLM, nt, "DisplayVersion", WOW64)
        edition, _ = reg_get_string(HKLM, nt, "EditionID", WOW64)
        build, _ = reg_get_string(HKLM, nt, "CurrentBuildNumber", WOW64)
        ubr_v, ubr_ok = reg_get_dword(HKLM, nt, "UBR", WOW64)
        ubr = str(ubr_v) if ubr_ok else ""
        try:
            if int(build) >= 22000 and product.startswith("Windows 10"):
                product = product.replace("Windows 10", "Windows 11", 1)
        except ValueError:
            pass
        arch = platform.machine() or ""
        arch = {"AMD64": "x64", "X86_64": "x64", "I386": "386", "X86": "386"}.get(arch.upper(), arch.lower())
        return {
            "productName": product,
            "EditionID": edition,
            "displayVersion": display,
            "build": build,
            "ubr": ubr,
            "arch": arch,
            "hostname": socket.gethostname(),
            "userName": os.environ.get("USERNAME", ""),
            "elevated": is_admin(),
        }

    # ----- 自启项 -----
    def collect_run_items(self):
        hives = [("HKLM", HKLM), ("HKCU", HKCU)]
        keys = [
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ]
        views = [("64", WOW64), ("32", WOW32)]
        out = []
        for hname, hroot in hives:
            for k in keys:
                for vlabel, wow in views:
                    try:
                        h = _open_key(hroot, k, wow)
                    except OSError:
                        continue
                    try:
                        vals = _enum_values(h)
                    finally:
                        h.Close()
                    for name, val, typ in vals:
                        if typ not in (REG_SZ, REG_EXPAND_SZ) or not isinstance(val, str):
                            continue
                        name = name or ""
                        if name.strip() == "" or val.strip() == "":
                            continue
                        cmd = expand_env(val)
                        exe_raw, _ = engine.split_exe(cmd)
                        exe = exe_raw.strip().strip('"').strip()
                        if exe != "" and "\\" not in exe:
                            out.append({
                                "hive": hname, "view": vlabel, "key": k, "name": name,
                                "command": cmd, "exePath": exe, "signature": "unknown",
                                "exists": False, "writableDir": False,
                            })
                            continue
                        exists, sig = self.signature_of(exe)
                        out.append({
                            "hive": hname, "view": vlabel, "key": k, "name": name,
                            "command": cmd, "exePath": exe, "signature": sig,
                            "exists": exists, "writableDir": engine.is_user_writable_path(exe),
                        })
        return out

    # ----- 启动文件夹 -----
    def collect_startup(self):
        dirs = []
        appdata = os.environ.get("APPDATA")
        if appdata:
            dirs.append(("user", os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
        programdata = os.environ.get("ProgramData")
        if programdata:
            dirs.append(("common", os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\Startup")))
        out = []
        for scope, d in dirs:
            try:
                ents = sorted(os.scandir(d), key=lambda e: e.name.lower())
            except OSError:
                continue
            for e in ents:
                try:
                    if e.is_dir() or e.name.lower() == "desktop.ini":
                        continue
                except OSError:
                    continue
                full = os.path.join(d, e.name)
                sig = "lnk"
                if os.path.splitext(e.name)[1].lower() != ".lnk":
                    _, sig = self.signature_of(full)
                out.append({
                    "scope": scope, "folder": d, "name": e.name, "target": full,
                    "signature": sig, "exists": True,
                    "writableDir": engine.is_user_writable_path(full),
                })
        return out

    # ----- 计划任务 -----
    def collect_tasks(self):
        root = os.path.join(self.sysroot, "System32", "Tasks")
        scan = {"root": root, "filesSeen": 0, "parseErrors": 0, "accessDenied": 0, "tasks": []}

        def onerror(_err):
            scan["accessDenied"] += 1

        for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
            dirnames.sort()
            for fn in sorted(filenames):
                path = os.path.join(dirpath, fn)
                scan["filesSeen"] += 1
                try:
                    st = os.stat(path)
                except OSError:
                    scan["parseErrors"] += 1
                    continue
                if st.st_size > 4 * 1024 * 1024:
                    scan["parseErrors"] += 1
                    continue
                try:
                    with open(path, "rb") as fh:
                        raw = fh.read()
                except PermissionError:
                    scan["accessDenied"] += 1
                    continue
                except OSError:
                    scan["parseErrors"] += 1
                    continue
                text = engine.decode_text(raw)
                try:
                    t = engine.parse_task_xml(text)
                except Exception:
                    scan["parseErrors"] += 1
                    continue
                rel = os.path.relpath(path, root).replace("/", "\\")
                t["file"] = rel
                t["path"] = "\\" + rel
                t["name"] = fn[:-4] if fn.endswith(".xml") else fn
                t["fileMod"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime))
                scan["tasks"].append(t)
        return scan

    # ----- 服务 -----
    def collect_services(self):
        svc_root = r"SYSTEM\CurrentControlSet\Services"
        out = []
        try:
            h = _open_key(HKLM, svc_root, WOW64)
        except OSError as exc:
            self.warn("读取服务列表失败：%s" % exc)
            return out
        try:
            names = _enum_subkeys(h)
        finally:
            h.Close()
        for name in names:
            try:
                sh = _open_key(HKLM, svc_root + "\\" + name, WOW64)
            except OSError:
                continue
            try:
                try:
                    image_path, _ = winreg.QueryValueEx(sh, "ImagePath")
                    if not isinstance(image_path, str):
                        image_path = ""
                except OSError:
                    image_path = ""
                try:
                    display, dt = winreg.QueryValueEx(sh, "DisplayName")
                    display = _decode_str(display, dt) if isinstance(display, str) else ""
                except OSError:
                    display = ""
                try:
                    start_v, st = winreg.QueryValueEx(sh, "Start")
                    start_err = not isinstance(start_v, int)
                    if isinstance(start_v, int):
                        start_v = int(start_v) & 0xFFFFFFFF
                except OSError:
                    start_v, start_err = 0, True
                try:
                    type_v, _ = winreg.QueryValueEx(sh, "Type")
                    type_v = int(type_v) if isinstance(type_v, int) else 0
                except OSError:
                    type_v = 0
            finally:
                sh.Close()
            if (not image_path) or image_path.strip() == "":
                continue
            raw_exe, _ = engine.split_exe(image_path)
            exe = engine.normalize_exe_path(raw_exe, self.sysroot, expand_env).strip().strip('"').strip()
            is_driver = (type_v & 0xF) in (1, 2)
            start = "" if start_err else str(start_v)
            sig = "unknown"
            exists = False
            if exe != "" and "\\" in exe:
                if is_driver:
                    # 驱动签名核验耗时较长且不在 V1 判定条件内，仅标注未验证
                    exists = os.path.isfile(exe)
                    sig = "unknown"
                else:
                    exists, sig = self.signature_of(exe)
            out.append({
                "name": name, "displayName": display, "imagePath": image_path, "exePath": exe,
                "start": start, "signature": sig,
                "writableDir": bool(exists and engine.is_user_writable_path(exe)),
                "driver": is_driver,
            })
        return out

    # ----- 管理员组 -----
    def collect_admins(self):
        accounts, ok, err = local_admins()
        if not ok:
            self.warn("读取本地管理员组失败：%s" % err)
            return [], False
        return [{"domain": d, "name": n} for d, n in accounts], True

    # ----- hosts -----
    def collect_hosts(self):
        p = os.path.join(self.sysroot, "System32", "drivers", "etc", "hosts")
        hi = {"path": p, "exists": False, "entries": [], "modTime": ""}
        try:
            with open(p, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            self.warn("读取 hosts 文件失败：%s" % exc)
            return hi
        hi["exists"] = True
        hi["entries"] = engine.parse_hosts(raw.decode("utf-8", errors="replace"))
        try:
            hi["modTime"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.stat(p).st_mtime))
        except OSError:
            pass
        return hi

    # ----- 代理 -----
    def collect_proxy(self):
        key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        p = {"enable": False, "server": "", "override": "", "autoConfigUrl": "", "modTime": ""}
        try:
            h = _open_key(HKCU, key, WOW64)
        except OSError:
            return p
        try:
            try:
                v, t = winreg.QueryValueEx(h, "ProxyEnable")
                if isinstance(v, int) and v == 1:
                    p["enable"] = True
            except OSError:
                pass
            for field, name in (("server", "ProxyServer"), ("override", "ProxyOverride"), ("autoConfigUrl", "AutoConfigURL")):
                try:
                    v, t = winreg.QueryValueEx(h, name)
                    if isinstance(v, str):
                        p[field] = _decode_str(v, t)
                except OSError:
                    pass
        finally:
            h.Close()
        return p

    # ----- RDP -----
    def collect_rdp(self):
        rdp = {"hasValue": False, "denyConnections": 0, "termServiceStart": "", "firewallRules": []}
        v, ok = reg_get_dword(HKLM, r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections", WOW64)
        if ok:
            rdp["hasValue"] = True
            rdp["denyConnections"] = int(v)
        v, ok = reg_get_dword(HKLM, r"SYSTEM\CurrentControlSet\Services\TermService", "Start", WOW64)
        if ok:
            rdp["termServiceStart"] = str(int(v))
        fw_key = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            h = _open_key(HKLM, fw_key, WOW64)
        except OSError:
            return rdp
        try:
            vals = _enum_values(h)
        finally:
            h.Close()
        for _name, val, typ in vals:
            if typ != REG_SZ or not isinstance(val, str) or val == "":
                continue
            desc = _rdp_firewall_rule(val)
            if desc:
                rdp["firewallRules"].append(desc)
                if len(rdp["firewallRules"]) >= 6:
                    break
        return rdp

    # ----- Defender -----
    def collect_defender(self):
        d = {"readOk": False, "exclusions": [], "realtime": -1, "policyRealtime": -1, "policyAntispyware": -1}
        excl_key = r"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
        denied = False
        try:
            h = _open_key(HKLM, excl_key, WOW64)
        except FileNotFoundError:
            d["readOk"] = True
        except OSError as exc:
            if getattr(exc, "winerror", None) == 2:
                d["readOk"] = True
            else:
                d["readOk"] = False
                d["err"] = str(exc)
                denied = True
                self.warn("读取 Defender 排除项失败（%s），R-16 排除项部分记为未完成检查" % exc)
        else:
            try:
                for name, _val, _typ in _enum_values(h):
                    if name and name.strip():
                        d["exclusions"].append(expand_env(name))
            finally:
                h.Close()
            d["readOk"] = True

        v, ok = reg_get_dword(HKLM, r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", WOW64)
        if ok:
            d["realtime"] = 1 if v != 0 else 0
        v, ok = reg_get_dword(HKLM, r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring", WOW64)
        if ok:
            d["policyRealtime"] = 1 if v != 0 else 0
        v, ok = reg_get_dword(HKLM, r"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware", WOW64)
        if ok:
            d["policyAntispyware"] = 1 if v != 0 else 0

        # 排除项被篡改保护拒绝读取时，改由 PowerShell 只读查询实时防护状态，
        # 至少能发现“实时防护被关闭”这一高危情形；排除项仍标注为未完整读取。
        if denied and d["realtime"] == -1 and d["policyRealtime"] == -1 and d["policyAntispyware"] == -1:
            info = _probe_defender_powershell()
            if info:
                disable_rt, rt_enabled = info.get("disable_rt"), info.get("rt_enabled")
                if disable_rt is True or rt_enabled is False:
                    d["realtime"] = 1
                    d["probe"] = "powershell"
                elif disable_rt is False or rt_enabled is True:
                    d["realtime"] = 0
                    d["probe"] = "powershell"
                if rt_enabled is not None:
                    d["rtEnabled"] = bool(rt_enabled)
        return d

    # ----- 浏览器扩展 -----
    def collect_extensions(self):
        local = os.environ.get("LOCALAPPDATA")
        out = []
        if not local:
            return out
        bases = [("Chrome", os.path.join(local, r"Google\Chrome\User Data")),
                 ("Edge", os.path.join(local, r"Microsoft\Edge\User Data"))]
        for bname, bdir in bases:
            try:
                ents = sorted(os.scandir(bdir), key=lambda e: e.name.lower())
            except OSError:
                continue
            for e in ents:
                try:
                    if not e.is_dir():
                        continue
                except OSError:
                    continue
                prof = e.name
                if prof != "Default" and not prof.startswith("Profile "):
                    continue
                merged = {}
                for fn in ("Secure Preferences", "Preferences"):
                    p = os.path.join(bdir, prof, fn)
                    try:
                        with open(p, "rb") as fh:
                            raw = fh.read()
                    except OSError:
                        continue
                    if not raw:
                        continue
                    try:
                        pf = json.loads(raw.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    settings = (((pf.get("extensions") or {}).get("settings")) or {})
                    if not isinstance(settings, dict):
                        continue
                    for eid, x in settings.items():
                        if eid in merged or not isinstance(x, dict):
                            continue
                        manifest = x.get("manifest") or {}
                        if not isinstance(manifest, dict):
                            manifest = {}
                        location = int(x.get("location") or 0)
                        mname = manifest.get("name") or ""
                        if location == 0 and mname == "":
                            continue
                        host_perms = manifest.get("host_permissions") or []
                        perms = manifest.get("permissions") or []
                        merged[eid] = {
                            "browser": bname, "profile": prof, "id": eid,
                            "name": mname, "version": manifest.get("version") or "",
                            "location": location, "path": x.get("path") or "",
                            "hostPerms": list(host_perms) if isinstance(host_perms, list) else [],
                            "perms": list(perms) if isinstance(perms, list) else [],
                            "hasUpdateUrl": bool((manifest.get("update_url") or "").strip()),
                            "state": int(x.get("state") or 0),
                        }
                out.extend(merged.values())
        return out

    # ----- 自动登录 -----
    def collect_auto_logon(self):
        wl = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
        a = {"autoAdminLogon": "", "defaultUserName": "", "defaultDomainName": "", "hasDefaultPassword": False}
        a["autoAdminLogon"], _ = reg_get_string(HKLM, wl, "AutoAdminLogon", WOW64)
        a["defaultUserName"], _ = reg_get_string(HKLM, wl, "DefaultUserName", WOW64)
        a["defaultDomainName"], _ = reg_get_string(HKLM, wl, "DefaultDomainName", WOW64)
        v, ok = reg_get_string(HKLM, wl, "DefaultPassword", WOW64)
        if ok and v != "":
            a["hasDefaultPassword"] = True
        return a

    # ----- 浏览器主页 / 启动页 / 默认搜索 -----
    def collect_browsers(self):
        res = {"readOk": True, "profiles": [], "errors": [], "dirsFound": []}
        local = os.environ.get("LOCALAPPDATA")
        if not local:
            return res
        bases = [("Chrome", os.path.join(local, r"Google\Chrome\User Data")),
                 ("Edge", os.path.join(local, r"Microsoft\Edge\User Data"))]
        for bname, bdir in bases:
            if not os.path.isdir(bdir):
                continue
            res["dirsFound"].append(bname)
            try:
                ents = sorted(os.scandir(bdir), key=lambda e: e.name.lower())
            except OSError as exc:
                res["errors"].append("%s：%s" % (bname, exc))
                continue
            for e in ents:
                try:
                    if not e.is_dir():
                        continue
                except OSError:
                    continue
                prof = e.name
                if prof != "Default" and not prof.startswith("Profile "):
                    continue
                p = os.path.join(bdir, prof, "Preferences")
                if not os.path.isfile(p):
                    continue
                try:
                    with open(p, "rb") as fh:
                        raw = fh.read()
                    pf = json.loads(raw.decode("utf-8", errors="replace"))
                    if not isinstance(pf, dict):
                        continue
                except Exception as exc:  # noqa: BLE001
                    res["errors"].append("%s/%s Preferences 解析失败：%s" % (bname, prof, exc))
                    continue
                sess = pf.get("session")
                if not isinstance(sess, dict):
                    sess = {}
                su = sess.get("startup_urls")
                if not isinstance(su, list):
                    su = []
                dsp = pf.get("default_search_provider_data")
                tpl = dsp.get("template_url_data") if isinstance(dsp, dict) else {}
                if not isinstance(tpl, dict):
                    tpl = {}
                if not tpl:
                    dsp2 = pf.get("default_search_provider")
                    if isinstance(dsp2, dict):
                        tpl = {
                            "short_name": dsp2.get("name") or "",
                            "keyword": dsp2.get("keyword") or "",
                            "url": dsp2.get("search_url") or dsp2.get("url") or "",
                        }
                st = sess.get("restore_on_startup")
                res["profiles"].append({
                    "browser": bname, "profile": prof,
                    "homepage": pf.get("homepage") if isinstance(pf.get("homepage"), str) else "",
                    "homepageIsNewTab": bool(pf.get("homepage_is_newtabpage")),
                    "startupType": int(st) if isinstance(st, int) else -1,
                    "startupUrls": [u for u in su if isinstance(u, str)],
                    "searchName": tpl.get("short_name") if isinstance(tpl.get("short_name"), str) else "",
                    "searchKeyword": tpl.get("keyword") if isinstance(tpl.get("keyword"), str) else "",
                    "searchUrl": tpl.get("url") if isinstance(tpl.get("url"), str) else "",
                })
        if not res["profiles"] and res["errors"]:
            res["readOk"] = False
        return res

    # ----- R-17 防护组件：Windows 安全相关服务启动类型 -----
    def collect_security_services(self):
        out = {"readOk": False, "items": []}
        defs = [
            ("WinDefend", "Microsoft Defender 防病毒服务"),
            ("SecurityHealthService", "Windows 安全中心服务"),
            ("wscsvc", "安全中心"),
            ("mpssvc", "Windows Defender 防火墙"),
        ]
        known = 0
        for name, label in defs:
            item = {"name": name, "displayName": label, "exists": None, "start": ""}
            try:
                with _open_key(HKLM, r"SYSTEM\CurrentControlSet\Services" + "\\" + name, WOW64) as k:
                    item["exists"] = True
                    try:
                        v, _t = winreg.QueryValueEx(k, "Start")
                        if isinstance(v, int):
                            item["start"] = str(int(v) & 0xFFFFFFFF)
                            known += 1
                    except OSError:
                        pass
            except FileNotFoundError:
                item["exists"] = False
                known += 1
            except OSError:
                item["exists"] = None
            out["items"].append(item)
        out["readOk"] = known > 0
        return out

    # ----- R-11 TCP 监听端口与已建立连接（GetExtendedTcpTable）-----
    def collect_network(self, proc_items):
        net = {
            "readOk": False, "listeners": [], "connections": [], "errors": [],
            "source": "GetExtendedTcpTable（IPv4/IPv6，TCP_TABLE_OWNER_PID_ALL）+ Win32_Process 进程归属",
        }
        pmap = {}
        for it in proc_items or []:
            try:
                pmap[int(it.get("pid") or 0)] = it
            except (TypeError, ValueError):
                pass
        rows = []
        fam_ok = 0
        for af, proto, row_cls in ((2, "TCP", _MIB_TCPROW_OWNER_PID),
                                   (23, "TCPv6", _MIB_TCP6ROW_OWNER_PID)):
            try:
                rr = _tcp_table(af, row_cls)
                fam_ok += 1
                for r in rr:
                    rows.append((proto, r))
            except Exception as exc:  # noqa: BLE001
                net["errors"].append("%s：%s" % (proto, exc))
        net["readOk"] = fam_ok > 0
        if not net["readOk"]:
            return net

        sig_cache = {}

        def describe(pid):
            p = pmap.get(pid) or {}
            name = p.get("name") or ("System" if pid == 4 else "")
            exe = p.get("exePath") or ""
            writable = bool(exe and engine.is_user_writable_path(exe))
            sig = ""
            if writable:
                key = exe.lower()
                if key not in sig_cache:
                    sig_cache[key] = self.signature_of(exe)[1]
                sig = sig_cache[key]
            return {
                "pid": pid, "process": name, "exePath": exe,
                "writableDir": writable, "signature": sig,
                "scriptHost": name.lower() in SCRIPT_HOST_NET,
            }

        seen_listen = set()
        for proto, r in rows:
            if r["state"] == 2:
                key = (r["pid"], r["lport"])
                if key in seen_listen:
                    continue
                seen_listen.add(key)
                info = describe(r["pid"])
                info.update({
                    "proto": proto, "localAddr": r["addr"], "localPort": r["lport"],
                    "loopbackOnly": r["addr"] in ("127.0.0.1", "::1"),
                })
                net["listeners"].append(info)
            elif r["state"] == 5 and r["rport"] > 0:
                info = describe(r["pid"])
                info.update({
                    "proto": proto, "localAddr": r["addr"], "localPort": r["lport"],
                    "remoteAddr": r["raddr"], "remotePort": r["rport"],
                    "remotePrivate": _is_private_addr(r["raddr"]),
                })
                net["connections"].append(info)
        return net


def _is_private_addr(addr):
    """判断远端地址是否属于内网 / 回环 / 链路本地等非公网范围；无法解析时按非公网处理。"""
    a = (addr or "").strip().lower()
    if a.startswith("::ffff:"):
        a = a[7:]
    if "%" in a:
        a = a.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(a)
    except ValueError:
        return True
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified)


def _tcp_table(af, row_cls):
    """调用 iphlpapi.GetExtendedTcpTable(AF, TCP_TABLE_OWNER_PID_ALL=5) 读取 TCP 表。"""
    iphlp = ctypes.WinDLL("iphlpapi", use_last_error=True)
    fn = iphlp.GetExtendedTcpTable
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, ctypes.c_uint, wt.ULONG]
    fn.restype = wt.DWORD
    size = wt.DWORD(0)
    fn(None, ctypes.byref(size), False, af, 5, 0)
    if size.value == 0:
        return []
    buf = ctypes.create_string_buffer(size.value)
    rc = fn(buf, ctypes.byref(size), False, af, 5, 0)
    if rc != 0:
        raise OSError("GetExtendedTcpTable 返回错误码 %d" % rc)
    n = struct.unpack_from("<I", buf.raw, 0)[0]
    rsz = ctypes.sizeof(row_cls)
    out = []
    off = 4
    for _i in range(n):
        if off + rsz > len(buf.raw):
            break
        r = row_cls.from_buffer_copy(buf.raw[off:off + rsz])
        off += rsz
        lport = ((r.dwLocalPort & 0xFF) << 8) | ((r.dwLocalPort >> 8) & 0xFF)
        rport = ((r.dwRemotePort & 0xFF) << 8) | ((r.dwRemotePort >> 8) & 0xFF)
        if af == 2:
            addr = socket.inet_ntoa(struct.pack("<I", r.dwLocalAddr))
            raddr = socket.inet_ntoa(struct.pack("<I", r.dwRemoteAddr))
        else:
            addr = socket.inet_ntop(socket.AF_INET6, bytes(r.ucLocalAddr))
            raddr = socket.inet_ntop(socket.AF_INET6, bytes(r.ucRemoteAddr))
        out.append({"addr": addr, "lport": lport, "raddr": raddr, "rport": rport,
                    "state": r.dwState, "pid": r.dwOwningPid})
    return out


def _run_powershell(script, timeout=20):
    """以 -NoProfile -EncodedCommand 只读执行一段 PowerShell，返回 stdout 字节或 None。

    载荷的 Base64 串会登记到 INTERNAL_PROBE_TOKENS，供进程规则排除体检程序自身的探针进程。
    """
    ps = os.path.join(os.environ.get("SystemRoot") or r"C:\Windows",
                      "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(ps):
        return None
    try:
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    except Exception:
        return None
    INTERNAL_PROBE_TOKENS.append(enc)
    try:
        creation = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW
        proc = subprocess.run(
            [ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, creationflags=creation,
        )
    except Exception:
        return None
    return proc.stdout or b""


def _probe_defender_powershell():
    """只读调用系统自带 PowerShell 查询 Defender 实时防护状态（排除项需管理员，不在此查询）。

    返回 {"disable_rt": bool|None, "rt_enabled": bool|None, "am_enabled": bool|None}；失败返回 None。
    """
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$p=Get-MpPreference;"
        "if($p){Write-Output ('DISABLE_RT=' + $p.DisableRealtimeMonitoring)};"
        "$s=Get-MpComputerStatus;"
        "if($s){Write-Output ('RT_ENABLED=' + $s.RealTimeProtectionEnabled);"
        "Write-Output ('AM_ENABLED=' + $s.AntivirusEnabled)}"
    )
    raw = _run_powershell(script, timeout=12)
    if raw is None:
        return None
    out = {}
    text = raw.decode("utf-8", errors="ignore")
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().lower()
        if k == "DISABLE_RT":
            out["disable_rt"] = v == "true"
        elif k == "RT_ENABLED":
            out["rt_enabled"] = v == "true"
        elif k == "AM_ENABLED":
            out["am_enabled"] = v == "true"
    return out or None


_SYSTEM_PROBE_SCRIPT = r"""
[Console]::OutputEncoding=[Text.Encoding]::UTF8;
$ErrorActionPreference='SilentlyContinue';
$ProgressPreference='SilentlyContinue';
$procs=@(Get-CimInstance Win32_Process | ForEach-Object { [pscustomobject]@{p=[int]$_.ProcessId;pp=[int]$_.ParentProcessId;n=[string]$_.Name;e=[string]$_.ExecutablePath;c=[string]$_.CommandLine} });
$st=New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine');
$st.Open('ReadOnly');
$lm=@($st.Certificates | ForEach-Object { [pscustomobject]@{t=$_.Thumbprint;s=[string]$_.Subject;i=[string]$_.Issuer;x=$_.NotAfter.ToString('yyyy-MM-dd')} });
$st.Close();
$st2=New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','CurrentUser');
$st2.Open('ReadOnly');
$cu=@($st2.Certificates | ForEach-Object { [pscustomobject]@{t=$_.Thumbprint;s=[string]$_.Subject;i=[string]$_.Issuer;x=$_.NotAfter.ToString('yyyy-MM-dd')} });
$st2.Close();
$sh=New-Object -ComObject WScript.Shell;
$dirs=@([Environment]::GetFolderPath('Desktop'),[Environment]::GetFolderPath('CommonDesktopDirectory'),[Environment]::GetFolderPath('Programs'),[Environment]::GetFolderPath('CommonPrograms'),[Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'),(Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'));
$seen=@{};$lnks=@();
foreach($d in $dirs){ if($d -and (Test-Path -LiteralPath $d)){ Get-ChildItem -LiteralPath $d -Filter *.lnk -Recurse -ErrorAction SilentlyContinue | ForEach-Object { if(-not $seen.ContainsKey($_.FullName)){ $seen[$_.FullName]=1; $l=$sh.CreateShortcut($_.FullName); $lnks += [pscustomobject]@{f=[string]$_.FullName;t=[string]$l.TargetPath;a=[string]$l.Arguments} } } } }
[pscustomobject]@{procs=$procs;lm=$lm;cu=$cu;lnks=$lnks} | ConvertTo-Json -Compress -Depth 5
"""


def _probe_system_powershell():
    """一次 PowerShell 只读查询聚合获取：进程与命令行、根证书库、快捷方式（约 1 秒）。"""
    raw = _run_powershell(_SYSTEM_PROBE_SCRIPT, timeout=25)
    if not raw:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _norm_cert(x):
    if not isinstance(x, dict):
        return None
    tp = str(x.get("t") or "").strip().upper()
    if not tp:
        return None
    return {"thumbprint": tp, "subject": str(x.get("s") or ""),
            "issuer": str(x.get("i") or ""), "notAfter": str(x.get("x") or "")}


def _rdp_firewall_rule(rule):
    """判断一条防火墙规则字符串是否为“入站、允许、TCP 3389 且启用”。"""
    kv = {}
    for part in rule.split("|"):
        i = part.find("=")
        if i > 0:
            kv[part[:i].lower()] = part[i + 1:]
    if kv.get("action", "").upper() != "ALLOW":
        return ""
    if "dir" in kv and kv["dir"].lower() != "in":
        return ""
    if kv.get("active", "").lower() == "false":
        return ""
    ports = [p.strip() for p in (kv.get("lport") or "").split(",")]
    if "3389" not in ports:
        return ""
    name = kv.get("name") or "未命名规则"
    proto = kv.get("protocol") or "6"
    return "%s（协议 %s，LPort=%s）" % (name, proto, kv.get("lport", ""))


def collect():
    """执行一次完整只读体检采集，返回快照字典。"""
    c = Collector()
    snap = c.snap
    snap["collectedAt"] = time.strftime("%Y-%m-%d %H:%M:%S")
    snap["os"] = c.collect_os()
    snap["runItems"] = c.collect_run_items()
    snap["startupFiles"] = c.collect_startup()
    snap["tasks"] = c.collect_tasks()
    snap["services"] = c.collect_services()
    snap["processes"] = list_processes()
    snap["admins"], snap["adminsReadOk"] = c.collect_admins()
    snap["hosts"] = c.collect_hosts()
    snap["proxy"] = c.collect_proxy()
    snap["rdp"] = c.collect_rdp()
    snap["defender"] = c.collect_defender()
    snap["extensions"] = c.collect_extensions()
    snap["autoLogon"] = c.collect_auto_logon()
    snap["browsers"] = c.collect_browsers()
    snap["securityServices"] = c.collect_security_services()

    probe = _probe_system_powershell()
    proc_items = []
    if probe is not None:
        for x in probe.get("procs") or []:
            if not isinstance(x, dict):
                continue
            cmd = str(x.get("c") or "")
            # 排除体检程序自身发起的只读 PowerShell 探针进程
            if cmd and any(tok in cmd for tok in INTERNAL_PROBE_TOKENS):
                continue
            proc_items.append({
                "pid": int(x.get("p") or 0), "ppid": int(x.get("pp") or 0),
                "name": str(x.get("n") or ""), "cmdline": cmd,
                "exePath": str(x.get("e") or ""),
            })
        machine_roots = [z for z in (_norm_cert(x) for x in probe.get("lm") or []) if z]
        user_roots = [z for z in (_norm_cert(x) for x in probe.get("cu") or []) if z]
        shortcuts = []
        for x in probe.get("lnks") or []:
            if not isinstance(x, dict):
                continue
            shortcuts.append({"path": str(x.get("f") or ""), "target": str(x.get("t") or ""),
                              "args": str(x.get("a") or "")})
        snap["processDetails"] = {
            "readOk": True, "source": "Win32_Process（PowerShell CIM 只读查询）", "items": proc_items,
        }
        snap["certificates"] = {
            "readOk": True, "machineRoots": machine_roots, "userRoots": user_roots, "errors": [],
        }
        snap["shortcuts"] = {"readOk": True, "items": shortcuts}
    else:
        c.warn("系统进程命令行、受信任根证书与快捷方式聚合查询失败（PowerShell 超时或被策略限制），"
               "R-12、R-15 快捷方式部分与 R-17 证书部分记为未完成检查")
        snap["processDetails"] = {"readOk": False, "source": "Win32_Process（PowerShell CIM 只读查询）", "items": []}
        snap["certificates"] = {"readOk": False, "machineRoots": [], "userRoots": [], "errors": ["聚合查询失败"]}
        snap["shortcuts"] = {"readOk": False, "items": []}
    snap["network"] = c.collect_network(proc_items)
    if not snap["network"].get("readOk"):
        c.warn("读取 TCP 连接表失败，R-11 记为未完成检查")

    if not snap["warnings"]:
        snap.pop("warnings", None)
    return snap
