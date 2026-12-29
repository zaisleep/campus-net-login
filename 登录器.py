# -*- coding: utf-8 -*-
"""
登录器 · 校园网自动连接（基础版）
==================================
只做一件事：需要登录校园网（深澜 srun 认证）时自动登录。

设计原则：
  1. 本地离线：零第三方网络请求，密码用 Windows DPAPI 加密存本机
     （只有本机 + 本 Windows 账户可解，拷走无效）；
  2. 零打扰：配置一次之后，计划任务静默触发 —— 登录时 / 网络接通 / 每 15 分钟兜底，
     需要登录就登录，不需要直接退出，不弹任何窗口；
  3. 双击 exe：没配置过 → 打开配置窗口；已配置 → 静默执行一次连通性检查。

运行形态：
  · 计划任务触发（--headless）：静默执行，需要登录就登录。
  · 双击 exe（无参数 / --config）：打开配置窗口（主题跟随系统明暗）。

数据文件（%LOCALAPPDATA%\\登录器\\）：
  config.json   非密配置（账号、运营商后缀、门户地址、认证参数）
  secrets.dat   密码（DPAPI 加密）
  登录器.log    运行日志
"""
import base64
import ctypes
from ctypes import wintypes
import hashlib
import hmac
import http.client
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import queue
import time
import urllib.parse
import urllib.request
import webbrowser
import winreg

import tkinter as tk
import tkinter.font as tkfont
from tkinter import ttk

# ============ 目录与默认配置 ============
APP_NAME = "登录器"
APP_VERSION = "1.5.2"
GITHUB_OWNER = "zaisleep"   # GitHub 用户名（更新检查用）
GITHUB_REPO = "campus-net-login"
_BASE_DIR = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~\\AppData\\Local")
_DATA_DIR = os.environ.get("LOGIN_DATA_DIR") or os.path.join(_BASE_DIR, "登录器")
_LOG = os.path.join(_DATA_DIR, "登录器.log")
_WIN_STATE = os.path.join(_DATA_DIR, "window_state.json")
_CONFIG = os.path.join(_DATA_DIR, "config.json")
_SECRETS = os.path.join(_DATA_DIR, "secrets.dat")

PORTAL = "http://172.16.245.50"   # 默认门户地址（可在配置里改，适配其他学校）
CHECK_URL = "http://www.msftconnecttest.com/connecttest.txt"
_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"

cfg = {"username": "", "domain": "@dxwx", "portal": PORTAL,
       "ac_id": "1", "type": "1", "client_type": "1",
       "check_url": CHECK_URL, "check_keyword": "",
       "prefer": "wired",           # 网络偏好：wired=有线优先（默认），wifi=无线优先
       "wifi_ssid": "SWPU-EDU",     # 既无有线又无无线时自动连接的校园网 WiFi
       "verbose_log": False}        # 详细诊断日志开关（高级设置里手动开启，默认关闭只记精简日志）


_LOG_LOCK = threading.Lock()  # 后台状态线程 / 连接线程 / headless 主线程会并发写日志，加锁防止轮转与写入竞态
_PROC_T0 = time.time()        # 本模块开始执行的时刻（用于计算启动耗时，兜底用）
_RUN_T0 = 0.0                 # 本轮联网检测的起始时刻（ensure_online 里设置），耗时日志以此为基准
_TRACE = threading.local()    # 线程局部标记：只有真正在跑联网检测的线程才输出探测明细，GUI 定时状态轮询不刷日志
_VERBOSE = False              # 详细诊断日志总开关（由配置 verbose_log / 高级设置决定，默认关闭）


def _dur(sec: float) -> str:
    """耗时格式化：不足 1 秒显示 ms，否则显示带 2 位小数的秒。"""
    sec = max(0.0, float(sec))
    if sec < 1.0:
        return "%dms" % int(round(sec * 1000))
    return "%.2fs" % sec


def _trace_on() -> bool:
    return bool(getattr(_TRACE, "on", False))


def log(msg: str):
    line = time.strftime("[%Y-%m-%d %H:%M:%S] ") + msg
    try:
        with _LOG_LOCK:
            if os.path.exists(_LOG) and os.path.getsize(_LOG) > 512 * 1024:
                os.replace(_LOG, _LOG + ".old")
            with open(_LOG, "a", encoding="utf-8") as f:
                f.write(line + "\n")
    except OSError:
        pass


def vlog(msg: str):
    """仅详细诊断模式输出的普通日志（不带耗时前缀），发布版默认不写。"""
    if _VERBOSE:
        log(msg)


def tlog(msg: str):
    """耗时详细日志：消息前加「[耗时 x]」，x = 距本轮检测开始（ensure_online）经过的时间。
    只有开启详细诊断日志（高级设置里的开关）时才写入，平时完全静默。"""
    if not _VERBOSE:
        return
    try:
        base = _RUN_T0
        if base:
            log("[耗时 %s] %s" % (_dur(time.time() - base), msg))
        else:
            log(msg)
    except Exception:
        log(msg)


def dlog(msg: str):
    """探测明细日志：仅在详细诊断日志开启且处于联网检测线程内时输出（GUI 每 5 秒一次的状态探测不写日志）。"""
    if _VERBOSE and _trace_on():
        tlog(msg)


def _process_age() -> float:
    """当前进程自创建以来的秒数（含 PyInstaller 单文件解包、杀软扫描等启动耗时）。"""
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.GetProcessTimes.argtypes = [wintypes.HANDLE,
                                        ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                                        ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME)]
        k32.GetSystemTimeAsFileTime.argtypes = [ctypes.POINTER(wintypes.FILETIME)]
        c, e, k, u, now = (wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(),
                           wintypes.FILETIME(), wintypes.FILETIME())
        if k32.GetProcessTimes(k32.GetCurrentProcess(), ctypes.byref(c), ctypes.byref(e),
                               ctypes.byref(k), ctypes.byref(u)):
            k32.GetSystemTimeAsFileTime(ctypes.byref(now))
            ct = (c.dwHighDateTime << 32) | c.dwLowDateTime
            nt = (now.dwHighDateTime << 32) | now.dwLowDateTime
            age = (nt - ct) / 1e7
            if 0 <= age < 3600:
                return age
    except Exception:
        pass
    return max(0.0, time.time() - _PROC_T0)


# ============ 子进程统一隐藏控制台窗口 ============
# 本程序是 --noconsole 的 GUI 程序，但调用 schtasks / netsh / powershell 等控制台程序时
# 不加 CREATE_NO_WINDOW 会短暂闪出黑窗口；统一用这个常量，避免“打开 exe 闪几个黑框”。
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _run_hidden(args, timeout=15, **kw):
    """静默运行控制台命令（不闪黑窗），默认捕获输出。"""
    kw.setdefault("capture_output", True)
    kw.setdefault("creationflags", _CREATE_NO_WINDOW)
    return subprocess.run(args, timeout=timeout, **kw)


# ============ 本地加密（DPAPI） ============
_ENTROPY = b"campus-login-local-vault-v1"


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.c_void_p)]


_CRYPT32 = ctypes.windll.crypt32
_CRYPT32.CryptProtectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), ctypes.c_wchar_p, ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_DATA_BLOB)]
_CRYPT32.CryptProtectData.restype = ctypes.c_bool
_CRYPT32.CryptUnprotectData.argtypes = [
    ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p), ctypes.POINTER(_DATA_BLOB),
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(_DATA_BLOB)]
_CRYPT32.CryptUnprotectData.restype = ctypes.c_bool
_KERNEL32 = ctypes.windll.kernel32
_KERNEL32.LocalFree.argtypes = [ctypes.c_void_p]
_KERNEL32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(data: bytes) -> str:
    inp = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data), ctypes.c_void_p))
    ent = ctypes.create_string_buffer(_ENTROPY)
    ent_blob = _DATA_BLOB(len(_ENTROPY), ctypes.cast(ent, ctypes.c_void_p))
    out = _DATA_BLOB()
    if not _CRYPT32.CryptProtectData(
            ctypes.byref(inp), "campus-login", ctypes.byref(ent_blob),
            None, None, 0x01, ctypes.byref(out)):
        raise OSError("CryptProtectData failed")
    try:
        raw = ctypes.string_at(out.pbData, out.cbData)
        return base64.b64encode(raw).decode("ascii")
    finally:
        _KERNEL32.LocalFree(out.pbData)


def _dpapi_unprotect(enc: str) -> bytes:
    raw = base64.b64decode(enc)
    inp = _DATA_BLOB(len(raw), ctypes.cast(ctypes.create_string_buffer(raw), ctypes.c_void_p))
    ent = ctypes.create_string_buffer(_ENTROPY)
    ent_blob = _DATA_BLOB(len(_ENTROPY), ctypes.cast(ent, ctypes.c_void_p))
    out = _DATA_BLOB()
    if not _CRYPT32.CryptUnprotectData(
            ctypes.byref(inp), None, ctypes.byref(ent_blob),
            None, None, 0x01, ctypes.byref(out)):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        _KERNEL32.LocalFree(out.pbData)


def _save_secrets():
    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        with open(_SECRETS, "w", encoding="utf-8") as f:
            json.dump({"v": 1, "password": _dpapi_protect(cfg["password"].encode("utf-8"))}, f)
    except Exception:
        pass


_secrets_failed = False


def _load_secrets() -> str:
    global _secrets_failed
    _secrets_failed = False
    try:
        with open(_SECRETS, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return ""
    blob = str(data.get("password", ""))
    if not blob:
        return ""
    for attempt in range(3):
        try:
            return _dpapi_unprotect(blob).decode("utf-8")
        except Exception:
            if attempt < 2:
                time.sleep(0.5)
    _secrets_failed = True
    return ""


def load_config():
    raw = {}
    try:
        with open(_CONFIG, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, dict):
            raw = {}
        for k in cfg:
            if k in raw:
                cfg[k] = raw[k]
    except (OSError, ValueError):
        raw = {}
    if raw.get("password"):
        try:
            cfg["password"] = str(raw["password"])
            _save_secrets()
            raw.pop("password", None)
            with open(_CONFIG, "w", encoding="utf-8") as f:
                json.dump(raw, f, ensure_ascii=False, indent=2)
            log("已把明文密码迁移到 DPAPI 加密库（secrets.dat）")
        except Exception as e:
            log("密码迁移失败，本次仍用明文：%s" % e)
    else:
        cfg["password"] = _load_secrets()
    for k in ("portal", "ac_id", "type", "client_type", "check_url", "check_keyword", "domain"):
        cfg[k] = str(cfg.get(k, "")).strip()
    cfg["prefer"] = cfg.get("prefer", "wired")
    if cfg["prefer"] not in ("wired", "wifi"):
        cfg["prefer"] = "wired"
    cfg["wifi_ssid"] = str(cfg.get("wifi_ssid", "") or "SWPU-EDU").strip() or "SWPU-EDU"
    cfg["portal"] = cfg["portal"].rstrip("/") or PORTAL
    cfg["check_url"] = cfg["check_url"] or CHECK_URL
    v = cfg.get("verbose_log", False)
    if isinstance(v, str):
        v = v.strip().lower() in ("1", "true", "yes", "on")
    cfg["verbose_log"] = bool(v)
    global _VERBOSE
    _VERBOSE = cfg["verbose_log"]


def save_config():
    data = {k: v for k, v in cfg.items() if k != "password"}
    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        with open(_CONFIG, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except OSError:
        pass


# ============ 链路检测（有线优先，等网卡就绪） ============
_VIRTUAL_HINTS = ("atrust", "sangfor", "virtual", "vmware", "hyper-v", "vethernet",
                  "vpn", "tunnel", "tap-", "vbox", "loopback")


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [("lpSockaddr", ctypes.c_void_p), ("iSockaddrLength", ctypes.c_int)]


class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


_IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", ctypes.c_ulong), ("Flags", ctypes.c_ulong),
    ("Next", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS), ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int), ("DadState", ctypes.c_int),
    ("ValidLifetime", ctypes.c_ulong), ("LeaseLifetime", ctypes.c_ulong),
    ("CreationTime", ctypes.c_ulonglong)]


class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", ctypes.c_ulong), ("IfIndex", ctypes.c_ulong),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p), ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p), ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p), ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8), ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong), ("Mtu", ctypes.c_ulong), ("IfType", ctypes.c_ulong),
    ("OperStatus", ctypes.c_int), ("Ipv6IfIndex", ctypes.c_ulong),
    ("ZoneIndices", ctypes.c_ulong * 16), ("FirstPrefix", ctypes.c_void_p)]


def _link_entries():
    """[(kind, ip, ifIndex)]：只收集 OperStatus=1 且 DAD 状态为 Preferred(4) 的 IPv4。
    排除有线闪断后残留的旧 DHCP 废弃地址（DadState=3 Deprecated），避免拿失效 IP 去登录或误关 WiFi。"""
    out = []
    try:
        size = ctypes.c_ulong(64 * 1024)
        buf = ctypes.create_string_buffer(size.value)
        if ctypes.windll.iphlpapi.GetAdaptersAddresses(
                socket.AF_INET, 0x80 | 0x8 | 0x10, None,
                ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size)) != 0:
            return out
        p = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
        while p:
            a = p.contents
            p = a.Next
            if a.OperStatus != 1 or a.IfType not in (6, 71):
                continue
            name = ((a.FriendlyName or "") + " " + (a.Description or "")).lower()
            if any(w in name for w in _VIRTUAL_HINTS):
                continue
            q = a.FirstUnicastAddress
            while q:
                try:
                    u = q.contents
                    if int(u.DadState) != 4:   # 仅 Preferred(4)，跳过 Deprecated(3)/Tentative(1)
                        q = u.Next
                        continue
                    raw = ctypes.string_at(u.Address.lpSockaddr, 16)
                    if raw[0] == socket.AF_INET:
                        cand = socket.inet_ntoa(raw[4:8])
                        if not cand.startswith(("169.254.", "127.")):
                            out.append(("有线" if a.IfType == 6 else "无线", cand, int(a.IfIndex)))
                            break
                except Exception:
                    pass
                q = q.contents.Next
    except Exception:
        return out
    return out


def _link_candidates():
    return [(k, ip) for k, ip, _ in _link_entries()]


def _ifindex_for_ip(ip: str) -> int:
    if not ip:
        return 0
    for _k, lip, idx in _link_entries():
        if lip == ip:
            return idx
    # 兜底：地址刚连上/续租时 DAD 可能短暂处于 Tentative 而非 Preferred，仍应尽量找回 ifIndex 避免绑错出口
    try:
        size = ctypes.c_ulong(64 * 1024)
        buf = ctypes.create_string_buffer(size.value)
        if ctypes.windll.iphlpapi.GetAdaptersAddresses(
                socket.AF_INET, 0x80 | 0x8 | 0x10, None,
                ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size)) == 0:
            p = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
            while p:
                a = p.contents
                p = a.Next
                if a.OperStatus != 1:
                    continue
                q = a.FirstUnicastAddress
                while q:
                    u = q.contents
                    q = u.Next
                    try:
                        raw = ctypes.string_at(u.Address.lpSockaddr, 16)
                        if raw[0] == socket.AF_INET and socket.inet_ntoa(raw[4:8]) == ip:
                            return int(a.IfIndex)
                    except Exception:
                        pass
    except Exception:
        pass
    return 0


def wired_present():
    """有线网卡是否插着线（只看物理连接，不看有没有 IP）"""
    for kind, _ip in _link_candidates():
        if kind == "有线":
            return True
    try:
        size = ctypes.c_ulong(64 * 1024)
        buf = ctypes.create_string_buffer(size.value)
        if ctypes.windll.iphlpapi.GetAdaptersAddresses(
                socket.AF_INET, 0x80 | 0x8 | 0x10, None,
                ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size)) != 0:
            return False
        p = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
        while p:
            a = p.contents
            p = a.Next
            if a.OperStatus == 1 and a.IfType == 6:
                name = ((a.FriendlyName or "") + " " + (a.Description or "")).lower()
                if not any(w in name for w in _VIRTUAL_HINTS):
                    return True
    except Exception:
        return False
    return False


def _active_adapter_present() -> bool:
    """是否有活动网卡（有线/无线已启用且已连接），不管是否已拿到 IP"""
    try:
        size = ctypes.c_ulong(64 * 1024)
        buf = ctypes.create_string_buffer(size.value)
        if ctypes.windll.iphlpapi.GetAdaptersAddresses(
                socket.AF_INET, 0x80 | 0x8 | 0x10, None,
                ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size)) != 0:
            return False
        p = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
        while p:
            a = p.contents
            p = a.Next
            if a.OperStatus == 1 and a.IfType in (6, 71):
                name = ((a.FriendlyName or "") + " " + (a.Description or "")).lower()
                if not any(w in name for w in _VIRTUAL_HINTS):
                    return True
    except Exception:
        return False
    return False


def pick_link():
    """按用户偏好选择出口：有线优先（默认）或无线优先"""
    cands = _link_candidates()
    order = ("无线", "有线") if cfg.get("prefer") == "wifi" else ("有线", "无线")
    for want in order:
        for kind, ip in cands:
            if kind == want:
                return kind, ip
    return "", ""


# ============ 网络与 srun 认证协议 ============
_BIND_IP = ""
_BIND_IFIDX = 0
_LAST_LOGIN_ERR = ""
_LAST_LOGIN_ALREADY_ONLINE = False
_IP_UNICAST_IF = 31   # Windows IP_UNICAST_IF：在 connect() 之前固定出口网卡（需 htonl 网络字节序的 ifIndex）
_LINK_DOWN_ERRNOS = {10049, 10050, 10051, 10065, 10053, 10054, 10060, 10061}
_AUTH_REJECT_ERRS = ("username_error", "password_error", "auth_fail", "user_not_exist")


def _is_link_down(exc: Exception) -> bool:
    e = getattr(exc, "reason", exc)
    return getattr(e, "errno", None) in _LINK_DOWN_ERRNOS


class _DnsTimeoutError(TimeoutError):
    """DNS 解析超过硬预算（Python socket 超时不约束 getaddrinfo，单独限时）。"""


def _is_dns_err(exc: Exception) -> bool:
    e = getattr(exc, "reason", exc)
    if isinstance(e, (_DnsTimeoutError, socket.gaierror)):
        return True
    if getattr(e, "errno", None) in (11001, 11002, 11003, -2, -3):
        return True
    return "getaddrinfo" in str(e)


def _dns_resolve_ipv4(host: str, port: int, dns_timeout: float = 1.5):
    """带硬超时的 IPv4 解析：未认证时 DNS 服务器不响应，原生 getaddrinfo 会阻塞约 12 秒，
    导致登录前空等 24 秒以上、错过最佳认证窗口。IP 字面量直接返回，不经线程解析。"""
    try:
        socket.inet_pton(socket.AF_INET, host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, port))]
    except OSError:
        pass
    import queue
    q = queue.Queue(maxsize=1)

    def _worker():
        try:
            q.put(socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM))
        except Exception as e:
            q.put(e)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    try:
        r = q.get(timeout=max(0.2, dns_timeout))
    except queue.Empty:
        raise _DnsTimeoutError("DNS 解析超时（超过 %.1fs 预算）" % dns_timeout)
    if isinstance(r, Exception):
        raise r
    return r


def _open_bound_socket(host: str, port: int, timeout: float, source_ip: str = "", ifindex: int = 0):
    """在 connect 之前设置 IP_UNICAST_IF + bind 源 IP，确保流量只走指定网卡，绝不改走系统默认路由。
    整个解析+连接过程严格受 timeout 总预算约束（DNS 最多占用 min(timeout, 1.5s)）。"""
    budget = max(0.2, float(timeout))
    deadline = time.time() + budget
    last = None
    infos = _dns_resolve_ipv4(host, port, min(budget, 1.5))
    for af, st, proto, _canon, sa in infos:
        remain = deadline - time.time()
        if remain <= 0.05:
            last = socket.timeout("连接总预算耗尽")
            break
        s = None
        try:
            s = socket.socket(af, st, proto)
            s.settimeout(min(timeout, remain))
            if ifindex:
                try:
                    s.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!I", int(ifindex)))
                except OSError:
                    pass  # 旧系统不支持时仍有 source_ip bind 兜底
            if source_ip:
                s.bind((source_ip, 0))
            s.connect(sa)
            return s
        except OSError as e:
            last = e
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
    raise last or OSError("连接失败")


def _http_fetch(url: str, timeout: float, source_ip: str = "", ifindex: int = 0):
    """GET 并跟随最多 3 次跳转，返回 (状态码, 最终地址, 文本)。
    若指定 source_ip/ifindex，所有跳转请求均严格走该网卡，失败抛异常（绝不回退到其它网卡）。"""
    status, final_url, text = 0, url, ""
    for _ in range(4):
        u = urllib.parse.urlparse(url)
        host = u.hostname or ""
        port = u.port or (443 if u.scheme == "https" else 80)
        sock = _open_bound_socket(host, port, timeout, source_ip, ifindex)
        try:
            if u.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=host)
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            host_hdr = host if port in (80, 443) else "%s:%d" % (host, port)
            req = ("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
                   % (path, host_hdr)).encode("ascii", "ignore")
            sock.sendall(req)
            resp = http.client.HTTPResponse(sock)
            resp.begin()
            status = resp.status
            final_url = url
            location = resp.getheader("Location")
            if status in (301, 302, 303, 307, 308) and location:
                url = urllib.parse.urljoin(url, location)
                continue
            text = resp.read(8000).decode("utf-8", "replace")
            return status, final_url, text
        finally:
            try:
                sock.close()
            except Exception:
                pass
    return status, final_url, text


def _resolve_bind(source_ip, ifindex: int):
    """source_ip=None 表示沿用旧全局 _BIND_IP（兼容旧调用）；显式传 "" 表示不绑定。"""
    if source_ip is None:
        sip = _BIND_IP
        idx = ifindex or (_BIND_IFIDX if sip else 0)
        return sip, idx
    return source_ip, (ifindex or (0 if not source_ip else _ifindex_for_ip(source_ip)))


def http_get(url: str, timeout: float, source_ip=None, ifindex: int = 0) -> str:
    sip, idx = _resolve_bind(source_ip, ifindex)
    return _http_fetch(url, timeout, sip, idx)[2]


def parse_jsonp(raw: str) -> dict:
    return json.loads(raw[raw.find("(") + 1: raw.rfind(")")])


def full_username() -> str:
    return cfg["username"] + (cfg.get("domain") or "")


def portal_base() -> str:
    return cfg.get("portal") or PORTAL


def get_challenge(source_ip=None, ifindex: int = 0) -> dict:
    user = cfg["username"] + cfg.get("domain", "")
    url = "%s/cgi-bin/get_challenge?callback=jQuery&username=%s" % (
        portal_base(), urllib.parse.quote(user))
    return parse_jsonp(http_get(url, 5, source_ip=source_ip, ifindex=ifindex))


def srun_b64(data: bytes) -> str:
    out, i, n = [], 0, len(data)
    while i < n:
        b0, b1, b2 = data[i], data[i + 1] if i + 1 < n else 0, data[i + 2] if i + 2 < n else 0
        out.append(_ALPHA[b0 >> 2])
        out.append(_ALPHA[((b0 & 3) << 4) | (b1 >> 4)])
        out.append(_ALPHA[((b1 & 15) << 2) | (b2 >> 6)] if i + 1 < n else "=")
        out.append(_ALPHA[b2 & 63] if i + 2 < n else "=")
        i += 3
    return "".join(out)


def to_words(data: bytes, with_len: bool):
    v = []
    for i in range(0, len(data), 4):
        w = data[i]
        if i + 1 < len(data):
            w |= data[i + 1] << 8
        if i + 2 < len(data):
            w |= data[i + 2] << 16
        if i + 3 < len(data):
            w |= data[i + 3] << 24
        v.append(w & 0xFFFFFFFF)
    if with_len:
        v.append(len(data))
    return v


def xxtea_encrypt(v, k):
    n = len(v) - 1
    z, y = v[n], v[0]
    delta = 0x9E3779B9
    q = 6 + 52 // (n + 1)
    d = 0
    for _ in range(q):
        d = (d + delta) & 0xFFFFFFFF
        e = (d >> 2) & 3
        for p in range(n):
            y = v[p + 1]
            m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
            m = (m + ((y >> 3) ^ ((z << 4) & 0xFFFFFFFF) ^ (d ^ y))) & 0xFFFFFFFF
            m = (m + (k[(p & 3) ^ e] ^ z)) & 0xFFFFFFFF
            v[p] = (v[p] + m) & 0xFFFFFFFF
            z = v[p]
        y = v[0]
        m = ((z >> 5) ^ ((y << 2) & 0xFFFFFFFF)) & 0xFFFFFFFF
        m = (m + ((y >> 3) ^ ((z << 4) & 0xFFFFFFFF) ^ (d ^ y))) & 0xFFFFFFFF
        m = (m + (k[(n & 3) ^ e] ^ z)) & 0xFFFFFFFF
        v[n] = (v[n] + m) & 0xFFFFFFFF
        z = v[n]
    return v


def build_info(username_full: str, password: str, ip: str, acid: str, challenge: str) -> str:
    info_json = json.dumps({"username": username_full, "password": password, "ip": ip,
                            "acid": acid, "enc_ver": "srun_bx1"}, separators=(",", ":"))
    v = to_words(info_json.encode("utf-8"), True)
    k = to_words(challenge.encode("utf-8"), False)
    while len(k) < 4:
        k.append(0)  # XXTEA 要求 4-word 密钥，不足补零（防短 token 越界）
    enc = xxtea_encrypt(v, k)
    raw = b"".join((w & 0xFFFFFFFF).to_bytes(4, "little") for w in enc)
    return "{SRBX1}" + srun_b64(raw)


def _same_host(h1: str, h2: str) -> bool:
    return bool(h1 and h2) and (
        h1 == h2 or h1.endswith("." + h2) or h2.endswith("." + h1))


_PROBE_TIMEOUT = 1.5  # 外网探测单次超时：实测正常 0.6s 内返回，1.5s 足以区分"慢"与"不通"，
                      # 同时把命中不可达 CDN 节点时的等待从 3s 压到 1.5s（总耗时更稳）


def _probe_detail(url: str, timeout: float, sip: str, idx: int, builtin: str = ""):
    """单次外网探测，返回 (是否在线, 原因说明)。原因只用于详细日志，判定逻辑与旧版完全一致。"""
    t0 = time.time()
    try:
        status, final_url, raw = _http_fetch(url, timeout, sip, idx)
    except Exception as e:
        if _is_dns_err(e):
            return False, "DNS解析失败:%s（%s）" % (str(e)[:36] or type(e).__name__, _dur(time.time() - t0))
        return False, "请求异常:%s（%s）" % (str(e)[:50] or type(e).__name__, _dur(time.time() - t0))
    dt = _dur(time.time() - t0)
    if status not in (200, 204):
        return False, "HTTP 状态码 %s（%s）" % (status, dt)
    h1 = (urllib.parse.urlparse(url).hostname or "").lower()
    h2 = (urllib.parse.urlparse(final_url).hostname or "").lower()
    if not _same_host(h1, h2):   # 被校园网认证页劫持跳转 → 未在线
        return False, "被重定向到 %s（%s）" % (h2 or "未知地址", dt)
    data = raw.lower()
    if builtin == "204":
        return (status == 204), ("HTTP 204 通过（%s）" % dt if status == 204 else "状态码 %s（%s）" % (status, dt))
    if builtin == "baidu":
        ok = status == 200 and ("baidu" in data or "百度" in data) and "srun_portal" not in data
        return ok, ("百度页面关键字命中（%s）" % dt if ok else "页面无百度内容或含认证页标记（%s）" % dt)
    kw = (cfg.get("check_keyword") or "").strip().lower()
    if kw:
        ok = kw in data
        return ok, ("页面包含关键字「%s」（%s）" % (kw, dt) if ok else "页面不含关键字「%s」（%s）" % (kw, dt))
    if status == 204:
        return True, "HTTP 204 通过（%s）" % dt
    captive_markers = ("srun_portal", "srun_bx1", "ac_id", "get_challenge",
                       "challenge", "上网认证", "请登录", "上网登录", "portal")
    hit = next((m for m in captive_markers if m in data), "")
    if hit:
        return False, "返回的是认证页面（含「%s」，%s）" % (hit, dt)
    if h1.endswith("baidu.com"):
        ok = "baidu" in data or "百度" in data
        return ok, ("百度页面关键字命中（%s）" % dt if ok else "页面非百度内容（%s）" % dt)
    if h1.endswith("msftconnecttest.com"):
        ok = "microsoft connect test" in data
        return ok, ("微软连通性测试页命中（%s）" % dt if ok else "页面非预期内容（%s）" % dt)
    ok = len(data) >= 8
    return ok, ("响应长度 %d 字节（%s）" % (len(data), dt) if ok else "响应内容过短（%s）" % dt)


def _probe_once(url: str, timeout: float, sip: str, idx: int, builtin: str = "") -> bool:
    return _probe_detail(url, timeout, sip, idx, builtin)[0]


def is_online(source_ip=None, ifindex: int = 0) -> bool:
    """严格经指定网卡探测外网。先走 0.1s 级国内探测点（msftconnecttest 境外 CDN 实测约 2s 常超 1.5s 超时，易误判已在线为掉线）。"""
    sip, idx = _resolve_bind(source_ip, ifindex)
    user_url = cfg.get("check_url") or CHECK_URL
    probes = [
        ("http://connect.rom.miui.com/generate_204", 1.5, "204"),
        ("http://www.baidu.com", 1.5, "baidu"),
        (user_url, 2.5, ""),
    ]
    # 若用户自定义了非默认探测地址，把它放到最前尊重配置
    if "msftconnecttest.com" not in (user_url or "") and user_url not in ("http://www.baidu.com",):
        probes = [(user_url, 2.5, ""), probes[0], probes[1]]
    seen = set()
    t_all = time.time()
    idx_p = 0
    for u, t, kind in probes:
        if u in seen:
            continue
        seen.add(u)
        idx_p += 1
        dlog("外网探测 %d：%s（绑定 %s，单次超时 %s）" % (idx_p, u, sip or "默认出口", _dur(t)))
        ok, why = _probe_detail(u, t, sip, idx, kind)
        dlog("外网探测 %d → %s：%s" % (idx_p, "通过（判定在线）" if ok else "未通过", why))
        if ok:
            return True
        if why.startswith("DNS解析失败"):
            # 未认证校园网常直接阻断公网 DNS：域名解析失败说明当前未上网，
            # 立即进入认证，不再串行空等其余域名（每个域名解析都可能卡十几秒）
            dlog("首个探测域名解析即失败，判定未认证状态，跳过后续域名探测直接进入认证")
            return False
    dlog("外网探测全部未通过：判定当前为未在线（共 %d 个探测点，合计 %s）" % (idx_p, _dur(time.time() - t_all)))
    return False


def _ver_tuple(v: str):
    """版本号转元组：'v1.2.0' / '1.2.0' → (1, 2, 0)，非数字段忽略"""
    try:
        parts = [int(x) for x in re.split(r"[^0-9]+", str(v).strip()) if x]
        return tuple((parts + [0, 0, 0])[:3])
    except Exception:
        return (0, 0, 0)


def check_latest(owner: str, repo: str, timeout: float = 8.0):
    """查询 GitHub 最新 Release，返回 {tag, name, body, url, assets}；失败返回 None。

    仅用户主动点击「检查更新」时调用（走 api.github.com），与登录主流程无关。
    assets 为 [{"name", "url", "size"}]，用于自动更新下载安装包。
    """
    if not owner:
        return None
    try:
        conn = http.client.HTTPSConnection("api.github.com", timeout=timeout)
        try:
            conn.request("GET", "/repos/%s/%s/releases/latest" % (owner, repo),
                         headers={"User-Agent": "CampusLogin/%s" % APP_VERSION,
                                  "Accept": "application/vnd.github+json"})
            resp = conn.getresponse()
            if resp.status != 200:
                return None
            # 完整读取响应体：assets 字段位于 JSON 末尾，若按固定字节截断，长 Release 说明会导致
            # JSON 解析失败而查不到更新（上限 2MB 兜底，正常 Release 只有几十 KB）
            buf = b""
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 2 * 1024 * 1024:
                    break
            data = json.loads(buf.decode("utf-8", "replace"))
        finally:
            conn.close()
        assets = []
        for a in data.get("assets") or []:
            if isinstance(a, dict) and a.get("browser_download_url"):
                assets.append({"name": str(a.get("name", "")),
                               "url": str(a.get("browser_download_url", "")),
                               "size": int(a.get("size", 0) or 0)})
        return {"tag": str(data.get("tag_name", "")),
                "name": str(data.get("name", "")),
                "body": str(data.get("body", "")),
                "url": str(data.get("html_url", "")),
                "assets": assets}
    except Exception:
        return None


def pick_update_asset(info):
    """从 Release 资产里挑主程序 exe（优先同名「登录器.exe」），没有返回 None"""
    assets = (info or {}).get("assets") or []
    exes = [a for a in assets if str(a.get("name", "")).lower().endswith(".exe")
            and a.get("url")]
    for a in exes:
        if a.get("name") == APP_NAME + ".exe":
            return a
    return exes[0] if exes else None


_UPDATE_MIRRORS = ("https://gh-proxy.com/",)


def download_update(url: str, dest: str, progress=None, timeout: float = 15.0, cancel=None,
                    direct_budget: float = 12.0):
    """下载新版 exe 到 dest。progress(已下载字节, 总字节) 回调（总字节可能为 0）。

    直连 GitHub 经常只有几十 KB/s：先直连下载最多 direct_budget 秒，没下完就保留已下载部分，
    用 Range 断点续传切到加速镜像继续（镜像不支持 Range 返回 200 时自动重头来写，不会拼坏文件）。
    先写 dest.part，校验 MZ 头与大小后原子改名。cancel 置位时中止并清理临时文件，返回 False。
    """
    if not url:
        return False
    part = dest + ".part"
    candidates = [url]
    for m in _UPDATE_MIRRORS:
        candidates.append(m + url)
    overall_deadline = time.time() + 1800.0  # 全局兜底 30 分钟，不无限挂死
    try:
        if os.path.exists(part):
            os.remove(part)
        attempt = 0
        while attempt < 5 and time.time() < overall_deadline:
            if cancel is not None and cancel.is_set():
                raise InterruptedError("用户取消更新")
            u = candidates[min(attempt, len(candidates) - 1)]
            attempt += 1
            is_last = (attempt >= 4)
            deadline = (time.time() + 600.0) if is_last else (time.time() + direct_budget)
            got = os.path.getsize(part) if os.path.exists(part) else 0
            headers = {"User-Agent": "CampusLogin/%s" % APP_VERSION}
            if got > 0:
                headers["Range"] = "bytes=%d-" % got
            req = urllib.request.Request(u, headers=headers)
            switch = False
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    status = getattr(r, "status", None) or r.getcode() or 200
                    if got > 0 and status == 206:
                        cr = str(r.headers.get("Content-Range") or "")
                        total = int(cr.split("/")[-1]) if "/" in cr and cr.split("/")[-1].isdigit() else 0
                        mode = "ab"
                    else:
                        # 不支持续传或服务端忽略 Range：从头覆盖写，避免半截前缀污染
                        got = 0
                        total = int(r.headers.get("Content-Length") or 0)
                        mode = "wb"
                    reader = getattr(r, "read1", None) or r.read
                    with open(part, mode) as f:
                        while True:
                            if cancel is not None and cancel.is_set():
                                raise InterruptedError("用户取消更新")
                            if time.time() > deadline and not is_last:
                                switch = True
                                break
                            if time.time() > overall_deadline:
                                raise TimeoutError("下载超时")
                            chunk = reader(64 * 1024)
                            if not chunk:
                                break
                            got += len(chunk)
                            if got > 200 * 1024 * 1024:
                                raise ValueError("更新文件过大")
                            f.write(chunk)
                            if progress:
                                progress(got, total)
            except InterruptedError:
                raise
            except Exception:
                # 当前源超时/断流：有残留则下一轮带 Range 换镜像续传
                switch = True
            if switch:
                continue
            with open(part, "rb") as f:
                head = f.read(2)
            real = os.path.getsize(part)
            if head != b"MZ" or real < 100 * 1024 or (total > 0 and real != total):
                # 校验不通过不直接整体放弃：换镜像再试。非 MZ 垃圾内容先删掉避免下轮接在错误页后面续传
                if head != b"MZ":
                    try:
                        os.remove(part)
                    except OSError:
                        pass
                continue
            os.replace(part, dest)
            return True
        raise TimeoutError("多次尝试仍未下载完成")
    except Exception:
        try:
            if os.path.exists(part):
                os.remove(part)
        except OSError:
            pass
        return False


def stage_update(new_exe: str, target_exe: str, restart_args=("--config",)) -> bool:
    """生成隐藏 cmd 替换脚本：等本进程退出 → 覆盖旧 exe → 重新启动。

    运行中的 exe 不能被覆盖，所以由独立批处理在进程退出后抢占替换；
    最多重试 60 秒（应对杀软扫描/句柄延迟释放），脚本执行完自删。
    """
    try:
        bat = os.path.join(tempfile.gettempdir(),
                           "登录器_更新_%d.bat" % int(time.time() * 1000))
        args = " ".join('"%s"' % a for a in restart_args)
        cmd = "\r\n".join([
            "@echo off",
            'set "NEW=%s"' % new_exe,
            'set "CUR=%s"' % target_exe,
            "set N=60",
            ":loop",
            'move /y "%NEW%" "%CUR%" >nul 2>&1',
            "if not errorlevel 1 goto done",
            "set /a N-=1",
            "if %N% leq 0 goto done",
            "timeout /t 1 /nobreak >nul",
            "goto loop",
            ":done",
            'start "" "%CUR%" ' + args,
            'start /b "" cmd /c del "%~f0" >nul 2>&1',
            "exit /b",
            "",
        ])
        # cmd 默认按系统 ANSI(GBK) 读批处理，中文路径必须用 mbcs 写
        with open(bat, "w", encoding="mbcs", errors="replace") as f:
            f.write(cmd)
        subprocess.Popen(["cmd.exe", "/c", bat],
                         creationflags=0x08000000,  # CREATE_NO_WINDOW
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True)
        return True
    except Exception:
        return False


def login(source_ip=None, ifindex: int = 0) -> bool:
    global _LAST_LOGIN_ERR, _LAST_LOGIN_ALREADY_ONLINE
    _LAST_LOGIN_ERR = ""
    _LAST_LOGIN_ALREADY_ONLINE = False
    # 密码惰性加载：内存无缓存时自动从 DPAPI 密码库读取；取不到属于配置问题，直接失败，不重试也不触发 WiFi 重置
    pw = cfg.get("password") or _load_secrets()
    if not pw:
        _LAST_LOGIN_ERR = "password_error"
        log("未读取到已保存的密码，请先打开登录器填写并保存密码")
        tlog("登录终止：未取到密码（内存与 DPAPI 密码库均为空），按配置错误处理，不重试、不重置 WiFi")
        return False
    cfg["password"] = pw
    t_start = time.time()
    # sign_error / 会话 IP 差异多为并发登录、challenge 被顶掉或网关侧地址转换导致的瞬时失败：
    # 换新 challenge 最多重试 3 轮，不再一击即退；不把中间重试写进精简日志
    sip, idx = _resolve_bind(source_ip, ifindex)
    tlog("登录认证开始：出口=%s（ifIndex=%s），最多 3 轮尝试" % (sip or "默认", idx or "自动"))
    last_err = "login_failed"
    for attempt in range(3):
        try:
            p0 = time.time()
            tlog("登录环节 1/3：请求挑战码 get_challenge 开始")
            ch = get_challenge(source_ip=sip, ifindex=idx)
            tlog("登录环节 1/3：获取挑战码完成（%s）" % _dur(time.time() - p0))
            token = ch["challenge"]
            ch_ip = ch.get("client_ip") or ch.get("online_ip") or ""
            if not ch_ip or not token:
                _LAST_LOGIN_ERR = "no_token"
                tlog("登录中止：挑战码响应缺少 token 或 client_ip，无法继续")
                return False
            if sip and ch_ip and ch_ip != sip:
                # 网关侧地址转换（如返回 10.99.99.99）时服务器按 client_ip 记录会话，不能因此拒绝登录；
                # 与官方网页一致优先用服务器返回的 IP 提交，失败再换本机网卡 IP 提交
                cands = [ch_ip, sip]
                log("认证返回 IP（%s）与网卡 IP（%s）不一致，依次尝试提交" % (ch_ip, sip))
                tlog("出口 IP 存在差异（服务器视角 %s，本机网卡 %s），依次尝试提交（已用时 %s）"
                     % (ch_ip, sip, _dur(time.time() - t_start)))
            else:
                cands = [ch_ip]
            username_full = full_username()
            acid = str(cfg.get("ac_id", "1"))
            hmd5 = hmac.new(token.encode("utf-8"), pw.encode("utf-8"), hashlib.md5).hexdigest()
            for ip in cands:
                info = build_info(username_full, pw, ip, acid, token)
                s = token + username_full + token + hmd5 + token + str(cfg.get("type", "1")) + token + ip \
                    + token + "200" + token + str(cfg.get("client_type", "1")) + token + info
                chksum = hashlib.sha1(s.encode("utf-8")).hexdigest()
                params = {
                    "action": "login", "username": username_full, "password": "{MD5}" + hmd5,
                    "os": "Windows 10", "name": "Windows", "nas_ip": "", "double_stack": "0",
                    "chksum": chksum, "info": info, "ac_id": acid, "ip": ip,
                    "n": "200", "type": str(cfg.get("type", "1")),
                    "client_type": str(cfg.get("client_type", "1")),
                    "captchaId": "", "captchaVal": "", "mac": "", "callback": "jQuery",
                }
                url = portal_base() + "/cgi-bin/srun_portal?" + urllib.parse.urlencode(params)
                tlog("登录环节 2/3：提交认证请求（参数 IP=%s，绑定源 IP=%s，超时 8s）" % (ip, sip or "默认"))
                p0 = time.time()
                res = parse_jsonp(http_get(url, 8, source_ip=sip, ifindex=idx))
                dt_sub = _dur(time.time() - p0)
                if res.get("error") == "ok" or res.get("suc_msg") == "ip_already_online_error":
                    if res.get("suc_msg") == "ip_already_online_error":
                        _LAST_LOGIN_ALREADY_ONLINE = True
                        log("已在线，无需重复登录（IP: %s）" % ip)
                    else:
                        log("登录成功（%s）" % res.get("suc_msg", "login_ok"))
                    tlog("登录环节 3/3：认证服务器返回 %s（请求耗时 %s，login 总耗时 %s）"
                         % (res.get("suc_msg") or res.get("error") or "ok", dt_sub, _dur(time.time() - t_start)))
                    return True
                err = res.get("error")
                last_err = str(err or "login_failed")
                tlog("登录环节 3/3：候选 IP %s 未通过（error=%s，请求耗时 %s）" % (ip, last_err, dt_sub))
                if err in _AUTH_REJECT_ERRS:
                    _LAST_LOGIN_ERR = last_err
                    log("登录失败：%s" % (res.get("error_msg") or err))
                    return False
                if err == "sign_error":
                    # challenge 已被顶掉/作废：本 token 剩余候选不再重发，直接换新 challenge
                    break
            if attempt < 2:
                time.sleep(0.4 * (attempt + 1))
                continue
            break
        except Exception as e:
            if _is_link_down(e):
                _LAST_LOGIN_ERR = "link_down"
                log("登录失败：本地链路不可达")
                tlog("登录认证结束：本地链路不可达（%s，总耗时 %s）" % (e, _dur(time.time() - t_start)))
                return False
            last_err = str(e)[:60] or "exception"
            tlog("登录认证第 %d/3 轮出现异常（%s），%s" % (attempt + 1, last_err,
                 "0.6s 后换新挑战码重试" if attempt < 2 else "不再重试"))
            if attempt < 2:
                time.sleep(0.6)
                continue
            _LAST_LOGIN_ERR = "exception"
            log("登录失败：%s" % e)
            tlog("登录认证结束：异常（%s，总耗时 %s）" % (e, _dur(time.time() - t_start)))
            return False
    _LAST_LOGIN_ERR = last_err
    log("登录失败：%s" % last_err)
    tlog("登录认证结束：多轮尝试均未成功（error=%s，总耗时 %s）" % (last_err, _dur(time.time() - t_start)))
    return False


# ============ 系统优化（网卡节能关闭，提权执行） ============
_SYSOPT_MARK = os.path.join(_DATA_DIR, "system_tweaks.json")


def run_sysopt() -> str:
    """一键优化：关闭网卡省电、无线适配器省电、PCIe 节能（需管理员权限）。
    返回结果文案。"""
    done = []

    def sh(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=30, shell=True,
                               creationflags=_CREATE_NO_WINDOW)
            return r.returncode == 0
        except Exception:
            return False

    # 1) 所有网络适配器：不允许计算机关闭此设备以节约电源（PnPCapabilities=24）
    try:
        base = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
        n = 0
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base) as k:
            i = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base + "\\" + sub_name,
                                        0, winreg.KEY_SET_VALUE) as sk:
                        winreg.SetValueEx(sk, "PnPCapabilities", 0, winreg.REG_DWORD, 24)
                        n += 1
                except OSError:
                    pass
        if n:
            done.append("网卡节能已关闭（%d 个适配器）" % n)
    except OSError:
        pass

    # 2) 无线适配器省电模式 → 最高性能（AC 与 DC）
    for mode in ("setacvalueindex", "setdcvalueindex"):
        if sh('powercfg /%s scheme_current 19cbb8fa-5279-450e-9fac-8a3d5fedd0c1 '
              '12bbebe6-58d6-4636-95bb-3217ef867c1a 0' % mode):
            done.append("无线省电已关闭")
            break
    sh("powercfg /setactive scheme_current")

    # 3) PCIe 链路状态电源管理 → 关闭（AC 与 DC）
    for mode in ("setacvalueindex", "setdcvalueindex"):
        if sh('powercfg /%s scheme_current 501a4d13-42af-4429-9fd1-a8218c268e20 '
              'ee12f906-d277-404b-b6da-e5fa1a576576 0' % mode):
            done.append("PCIe 节能已关闭")
            break
    sh("powercfg /setactive scheme_current")

    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        with open(_SYSOPT_MARK, "w", encoding="utf-8") as f:
            json.dump({"done_at": time.strftime("%Y-%m-%d %H:%M:%S"), "items": done}, f,
                      ensure_ascii=False, indent=2)
    except OSError:
        pass
    return "；".join(done) if done else "未发现可优化项（可能已优化过）"


def sysopt_done() -> bool:
    return os.path.exists(_SYSOPT_MARK)


def request_sysopt():
    """以管理员权限自拉起执行系统优化（弹一次 UAC）。"""
    try:
        if getattr(sys, "frozen", False):
            exe = '"%s"' % os.path.abspath(sys.executable)
            args = "--sysopt"
        else:
            # 源码模式：拉起 python.exe 并把脚本路径作为参数，避免误用文件关联打开 .py
            exe = '"%s"' % sys.executable
            args = '"%s" --sysopt' % os.path.abspath(__file__)
        ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, None, 1)
        return True
    except Exception:
        return False


# ============ 主流程：需要登录时出手，不需要则退 ============
LINK_WAIT = 30     # 网卡在途（拿地址中）时的最长等待（秒）
NO_LINK_GIVEUP = 6  # 无任何活动网卡时快速放弃的观察窗口（秒）
WIFI_CONNECT_WAIT = 40  # 开启 WiFi 后等待无线出口就绪的最长时间（秒）


def _find_kind_ip(kind: str):
    """返回该类型（有线/无线）首个 Preferred 地址 (ip, ifIndex)，无则 ("", 0)。"""
    for k, ip, idx in _link_entries():
        if k == kind:
            return ip, idx
    return "", 0


def _link_still_valid(kind: str, ip: str) -> bool:
    for k, lip, _idx in _link_entries():
        if k == kind and lip == ip:
            return True
    return False


def _ip_still_present(ip: str) -> bool:
    for _k, lip, _idx in _link_entries():
        if lip == ip:
            return True
    return False


def _link_stable(kind: str, ip: str, seconds: float) -> bool:
    """在 seconds 秒内同一类型同一 IP 始终存在（排除有线 1~2 秒闪断冒充稳定连接）。"""
    t0 = time.time()
    tlog("链路稳定检查开始：%s %s 需连续稳定 %s（每 0.4s 复查一次地址与物理连接）"
         % (kind, ip, _dur(seconds)))
    deadline = t0 + seconds
    nxt = 0.0  # 下一次“每秒播报”的时间点
    while time.time() < deadline:
        if not _link_still_valid(kind, ip):
            tlog("链路稳定检查失败：%s %s 地址已消失（已等待 %s）" % (kind, ip, _dur(time.time() - t0)))
            return False
        if kind == "有线" and not wired_present():
            tlog("链路稳定检查失败：有线物理连接已断开（已等待 %s）" % _dur(time.time() - t0))
            return False
        el = time.time() - t0
        if el >= nxt:
            tlog("链路稳定检查中：已等待 %.1fs / %.1fs，%s %s 地址正常%s"
                 % (el, seconds, kind, ip, "、网线在位" if kind == "有线" else ""))
            nxt = el + 1.0
        time.sleep(min(0.4, max(0.05, deadline - time.time())))
    ok = _link_still_valid(kind, ip) and (kind != "有线" or wired_present())
    tlog("链路稳定检查%s：%s %s（用时 %s）" % ("通过" if ok else "失败", kind, ip, _dur(time.time() - t0)))
    return ok


def _wlan_iface_info():
    """取物理无线网卡的 (FriendlyName, AdapterName GUID)。
    FriendlyName 如 'WLAN 2'（用于 netsh），GUID 如 '{923ED864-...}'（用于 wlanapi 精确对准这块网卡）。
    带 INCLUDE_ALL_INTERFACES：网卡被禁用后默认枚举不到，必须带此标志才能拿回名字重新启用。"""
    fallback = ("", "")
    try:
        size = ctypes.c_ulong(64 * 1024)
        buf = ctypes.create_string_buffer(size.value)
        # 0x100 INCLUDE_ALL_INTERFACES | 0x80 SKIP_GATEWAYS | 0x8 SKIP_DNS | 0x10 SKIP_ANYCAST
        if ctypes.windll.iphlpapi.GetAdaptersAddresses(
                socket.AF_INET, 0x100 | 0x80 | 0x8 | 0x10, None,
                ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
                ctypes.byref(size)) != 0:
            return fallback
        p = ctypes.cast(buf, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
        while p:
            a = p.contents
            p = a.Next
            if a.IfType != 71:
                continue
            name = a.FriendlyName or ""
            desc = a.Description or ""
            blob = (name + " " + desc).lower()
            if any(w in blob for w in _VIRTUAL_HINTS):
                continue
            # 排除 Wi-Fi Direct 虚拟网卡和未命名的「本地连接*」隐藏适配器（中英文系统）
            if "wi-fi direct" in blob or name.startswith(("本地连接*", "Local Area Connection*")):
                continue
            guid = (a.AdapterName or b"").decode("ascii", "ignore")
            cand = (name, guid.upper())
            if a.OperStatus == 6:  # NotPresent：驱动残留/幽灵网卡，优先不用
                if not fallback[0]:
                    fallback = cand
                continue
            return cand
    except Exception:
        return fallback
    return fallback


def _wlan_iface() -> str:
    """取物理无线网卡的 FriendlyName（如 'WLAN 2'），用于开启 WLAN 无线电。"""
    return _wlan_iface_info()[0]


_WLAN_RADIO_OPCODE = 4  # wlan_intf_opcode_radio_state（WLAN_INTF_OPCODE 从 0 递增：4）
_DOT11_RADIO_ON, _DOT11_RADIO_OFF = 1, 2  # DOT11_RADIO_STATE: UNKNOWN=0, ON=1, OFF=2


def _wlan_set_radio(on: bool) -> bool:
    """开关 WiFi 软件无线电（等同设置里的 WiFi 开关；需管理员权限，普通权限返回 5）。

    实测经验（MT7922 / Win11）：opcode 必须是 wlan_intf_opcode_radio_state = 4；
    WLAN_PHY_RADIO_STATE 为 3 个 DWORD（12 字节）；DOT11_RADIO_STATE: ON=1、OFF=2（0 是 UNKNOWN）。"""
    rc = -1
    try:
        wlan = ctypes.windll.wlanapi

        class _GUID(ctypes.Structure):
            _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                        ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

        class _WLAN_INTERFACE_INFO(ctypes.Structure):
            _fields_ = [("InterfaceGuid", _GUID),
                        ("strInterfaceDescription", ctypes.c_wchar * 256),
                        ("isState", ctypes.c_int)]

        class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
            _fields_ = [("dwNumberOfItems", ctypes.c_ulong),
                        ("dwIndex", ctypes.c_ulong),
                        ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1)]

        class _WLAN_PHY_RADIO_STATE(ctypes.Structure):
            _fields_ = [("dwPhyIndex", ctypes.c_ulong),
                        ("dot11SoftwareRadioState", ctypes.c_long),
                        ("dot11HardwareRadioState", ctypes.c_long)]

        wlan.WlanOpenHandle.argtypes = [ctypes.c_ulong, ctypes.c_void_p,
                                        ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p)]
        wlan.WlanOpenHandle.restype = ctypes.c_ulong
        wlan.WlanEnumInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.POINTER(ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST))]
        wlan.WlanEnumInterfaces.restype = ctypes.c_ulong
        wlan.WlanSetInterface.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_ulong,
                                          ctypes.c_ulong, ctypes.c_void_p, ctypes.c_void_p]
        wlan.WlanSetInterface.restype = ctypes.c_ulong
        wlan.WlanQueryInterface.argtypes = [ctypes.c_void_p, ctypes.POINTER(_GUID), ctypes.c_ulong,
                                            ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
                                            ctypes.POINTER(ctypes.c_void_p),
                                            ctypes.POINTER(ctypes.c_ulong)]
        wlan.WlanQueryInterface.restype = ctypes.c_ulong
        wlan.WlanFreeMemory.argtypes = [ctypes.c_void_p]
        wlan.WlanCloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

        handle = ctypes.c_void_p()
        negotiated = ctypes.c_ulong()
        rc = wlan.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
        if rc != 0:
            return False
        try:
            p_list = ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)()
            rc = wlan.WlanEnumInterfaces(handle, None, ctypes.byref(p_list))
            if rc != 0:
                return False
            try:
                n = p_list.contents.dwNumberOfItems
                if n < 1:
                    return False
                arr = ctypes.cast(ctypes.addressof(p_list.contents.InterfaceInfo),
                                  ctypes.POINTER(_WLAN_INTERFACE_INFO))
                # 优先选物理网卡那块（按 AdapterName GUID 匹配），找不到再用第一个
                target = arr[0]
                want = _wlan_iface_info()[1]
                if want:
                    for i in range(n):
                        g = arr[i].InterfaceGuid
                        s = ("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}" % (
                            g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2],
                            g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7])).upper()
                        if s == want:
                            target = arr[i]
                            break
                radio = _WLAN_PHY_RADIO_STATE(0, _DOT11_RADIO_ON if on else _DOT11_RADIO_OFF, 0)
                # 先查当前软件开关状态：已是目标状态就直接返回，避免无谓的切换
                qsize = ctypes.c_ulong()
                qdata = ctypes.c_void_p()
                qtype = ctypes.c_ulong()
                qrc = wlan.WlanQueryInterface(
                    handle, ctypes.byref(target.InterfaceGuid), _WLAN_RADIO_OPCODE, None,
                    ctypes.byref(qsize), ctypes.byref(qdata), ctypes.byref(qtype))
                if qrc == 0 and qdata and qsize.value >= 16:
                    try:
                        vals = (ctypes.c_ulong * (qsize.value // 4)).from_address(qdata.value)
                        nphy = vals[0]
                        for i in range(min(nphy, 64)):
                            base = 1 + i * 3
                            if vals[base] == 0:  # PHY 0 = 当前接口主 PHY
                                if vals[base + 1] == (1 if on else 2):
                                    return True
                                break
                    finally:
                        wlan.WlanFreeMemory(qdata)
                rc = wlan.WlanSetInterface(
                    handle, ctypes.byref(target.InterfaceGuid), _WLAN_RADIO_OPCODE,
                    ctypes.sizeof(radio), ctypes.byref(radio), None)
                return rc == 0
            finally:
                wlan.WlanFreeMemory(p_list)
        finally:
            wlan.WlanCloseHandle(handle, None)
    except Exception:
        return False


def _decode_console(raw: bytes) -> str:
    raw = raw or b""
    for enc in ("utf-8", "mbcs"):
        try:
            return raw.decode(enc)
        except Exception:
            pass
    return raw.decode("utf-8", "replace")


def _portal_tcp_ok(source_ip: str, ifindex: int, timeout: float = 1.5) -> bool:
    """TCP 直连校园网认证服务器（不需要认证通过），验证该网卡到 Portal 的三层链路真实可达。"""
    host, port = "?", 0
    try:
        u = urllib.parse.urlparse(portal_base())
        host = u.hostname or "172.16.245.50"
        port = u.port or (443 if u.scheme == "https" else 80)
        t0 = time.time()
        s = _open_bound_socket(host, port, timeout, source_ip, ifindex)
        try:
            s.close()
        except Exception:
            pass
        dlog("认证服务器 TCP %s:%s 连接成功（绑定 %s，%s）" % (host, port, source_ip or "默认", _dur(time.time() - t0)))
        return True
    except Exception as e:
        dlog("认证服务器 TCP %s:%s 连接失败（绑定 %s）：%s" % (host, port, source_ip or "默认", str(e)[:80]))
        return False


def _wait_portal_ready(source_ip: str, ifindex: int, seconds: float) -> bool:
    t0 = time.time()
    deadline = t0 + seconds
    tlog("认证服务器可达性检查开始：TCP %s（绑定 %s，最长等待 %s，每 0.5s 尝试一次）"
         % (portal_base(), source_ip, _dur(seconds)))
    tries = 0
    nxt = 0.0  # 下一次“每秒播报”的时间点
    while time.time() < deadline:
        if not _ip_still_present(source_ip):
            tlog("认证服务器可达性检查失败：本机地址 %s 已消失（已用时 %s）" % (source_ip, _dur(time.time() - t0)))
            return False
        tries += 1
        p0 = time.time()
        if _portal_tcp_ok(source_ip, ifindex, timeout=1.5):
            tlog("认证服务器可达：第 %d 次 TCP 连接成功（本次 %s，合计 %s）"
                 % (tries, _dur(time.time() - p0), _dur(time.time() - t0)))
            return _ip_still_present(source_ip)
        el = time.time() - t0
        if tries == 1 or el >= nxt:
            tlog("认证服务器暂不可达：已等待 %.1fs / %s，第 %d 次 TCP 尝试失败（本次 %s），继续重试"
                 % (el, _dur(seconds), tries, _dur(time.time() - p0)))
            nxt = el + 1.0
        time.sleep(0.5)
    tlog("认证服务器可达性检查失败：%s 内 TCP 始终不可达（共尝试 %d 次）" % (_dur(seconds), tries))
    return False


def _enable_wifi(ssid: str) -> bool:
    """打开 WiFi 开关（无线电）并连接指定 SSID（须已保存过该网络的凭据）。不动无线网卡本身。"""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t0 = time.time()
    try:
        # 1) 打开 WiFi 无线电开关（管理员权限下生效；普通权限被拒则静默忽略）
        tlog("开启 WiFi 步骤 1/2：把 WiFi 软件开关（无线电）切到「开」")
        p0 = time.time()
        radio_ok = _wlan_set_radio(True)
        tlog("开启 WiFi 步骤 1/2：软件开关切换%s（%s）"
             % ("成功" if radio_ok else "失败", _dur(time.time() - p0)))
        if not radio_ok and _is_admin():
            log("打开 WiFi 开关失败（WlanSetInterface radio_state 被拒）")
        # 2) 连接已保存的校园网（普通权限即可）
        #    无线电刚打开时网卡要几秒才就绪，connect 可能暂时被拒 → 每秒重试，最多 15 秒
        r = None
        tlog("开启 WiFi 步骤 2/2：netsh wlan connect name=%s（每秒重试，最多 15 次）" % ssid)
        for i in range(15):
            p0 = time.time()
            r = subprocess.run(["netsh", "wlan", "connect", "name=" + ssid],
                               capture_output=True, timeout=15, creationflags=flags)
            if r.returncode == 0:
                tlog("开启 WiFi 步骤 2/2：第 %d 次 netsh 发起连接成功（本次 %s，累计 %s）"
                     % (i + 1, _dur(time.time() - p0), _dur(time.time() - t0)))
                return True
            tlog("开启 WiFi 步骤 2/2：第 %d 次 netsh 发起连接未成功（rc=%d，本次 %s），1s 后重试"
                 % (i + 1, r.returncode, _dur(time.time() - p0)))
            time.sleep(1)
        out = _decode_console(r.stderr or r.stdout or b"").strip() if r else ""
        log("连接 WiFi %s 失败：%s" % (ssid, out[:120] or ("rc=%d" % (r.returncode if r else -1))))
        tlog("开启 WiFi 失败：15 次 netsh 连接尝试均未成功（累计 %s）" % _dur(time.time() - t0))
        return False
    except Exception as e:
        log("开启 WiFi 失败：%s" % e)
        tlog("开启 WiFi 异常：%s（累计 %s）" % (e, _dur(time.time() - t0)))
        return False


def _wait_wifi(ssid: str):
    """开启 WiFi 并等待无线出口就绪（Preferred IP + 到认证服务器 TCP 可达），返回 (kind, ip)。
    只有拿到 IP 但三层链路尚未就绪（例如刚关联上 AP 还在走安全状态机/DHCP 收敛）不会提前返回。"""
    t0 = time.time()
    tlog("连接 WiFi 流程开始：SSID=%s，打开开关并等待无线就绪（上限 %s）" % (ssid, _dur(WIFI_CONNECT_WAIT)))
    if not _enable_wifi(ssid):
        tlog("连接 WiFi 流程结束：开启 WiFi/发起连接失败（用时 %s）" % _dur(time.time() - t0))
        return "", ""
    deadline = time.time() + WIFI_CONNECT_WAIT
    nxt = 0.0  # 下一次“每秒播报”的时间点
    seen_wifi_ip = ""
    while time.time() < deadline:
        el = time.time() - t0
        wip_now = ""
        for kind, wip, widx in _link_entries():
            if kind == "无线":
                wip_now = wip
                if _portal_tcp_ok(wip, widx, timeout=1.5):
                    tlog("连接 WiFi 流程结束：无线就绪，地址 %s（ifIndex=%s），认证服务器 TCP 可达（用时 %s）"
                         % (wip, widx, _dur(time.time() - t0)))
                    return "无线", wip
                break
        if el >= nxt:
            if wip_now:
                seen_wifi_ip = wip_now
                tlog("等待无线就绪中：已等待 %.1fs / %s，已拿到无线地址 %s，但认证服务器暂不可达"
                     % (el, _dur(WIFI_CONNECT_WAIT), wip_now))
            else:
                tlog("等待无线就绪中：已等待 %.1fs / %s，无线网卡尚未拿到本机地址"
                     % (el, _dur(WIFI_CONNECT_WAIT)))
            nxt = el + 1.0
        time.sleep(0.8)
    # 超时但已有无线 Preferred IP：仍交给调用方尝试，不空等返回空
    wip, _idx = _find_kind_ip("无线")
    if wip:
        tlog("连接 WiFi 流程结束：等待 %s 超时，但已拿到无线地址 %s（认证服务器 TCP 仍不可达），继续交给登录尝试"
             % (_dur(WIFI_CONNECT_WAIT), wip))
        return "无线", wip
    tlog("连接 WiFi 流程结束：等待 %s 超时，未拿到无线地址%s"
         % (_dur(WIFI_CONNECT_WAIT), ("（曾拿到 " + seen_wifi_ip + "，现已消失）") if seen_wifi_ip else ""))
    return "", ""


def _wifi_off() -> None:
    """有线已连时关闭 WiFi：已连接则断开 + 关闭 WiFi 软件无线电开关（等同设置里的 WiFi 开关）。
    不碰无线网卡本身（不禁用适配器）；仅当拿不到管理员权限时才可能关不掉。"""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t0 = time.time()
    wconn = next((lip for k, lip in _link_candidates() if k == "无线"), "")
    if wconn:
        tlog("关闭 WiFi 步骤 1/2：检测到无线连接 %s，执行 netsh wlan disconnect（超时 10s）" % wconn)
        p0 = time.time()
        try:
            r = subprocess.run(["netsh", "wlan", "disconnect"],
                               capture_output=True, timeout=10, creationflags=flags)
            tlog("关闭 WiFi 步骤 1/2：netsh disconnect 完成（rc=%s，%s）"
                 % (getattr(r, "returncode", "?"), _dur(time.time() - p0)))
        except Exception as e:
            tlog("关闭 WiFi 步骤 1/2：netsh disconnect 异常（%s，%s）" % (str(e)[:60], _dur(time.time() - p0)))
    else:
        tlog("关闭 WiFi 步骤 1/2：当前无无线连接，无需断开")
    tlog("关闭 WiFi 步骤 2/2：把 WiFi 软件开关（无线电）切到「关」")
    p0 = time.time()
    ok = _wlan_set_radio(False)
    tlog("关闭 WiFi 步骤 2/2：软件开关切换%s（%s）" % ("成功" if ok else "失败", _dur(time.time() - p0)))
    if not ok and _is_admin():
        log("关闭 WiFi 失败（WlanSetInterface radio_state 被拒）")
    tlog("关闭 WiFi 结束：%s（总耗时 %s）" % ("已关闭" if ok else "未确认关闭", _dur(time.time() - t0)))


def needs_login(source_ip=None, ifindex: int = 0) -> bool:
    """「需要登录吗」判定：外网探测失败（断网 / 被认证页劫持 / 会话被踢）即需要登录。"""
    return not is_online(source_ip=source_ip, ifindex=ifindex)


_ONLINE_MUTEX = None


def _acquire_online_mutex(wait_sec: float = 45.0) -> bool:
    """跨进程互斥：计划任务与界面「测试连接」共用，避免并发 get_challenge 互相顶掉触发 sign_error。"""
    global _ONLINE_MUTEX
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        deadline = time.time() + wait_sec
        while True:
            h = k32.CreateMutexW(None, False, "Local\\CampusLoginOnlineRun")
            err = ctypes.get_last_error()
            if not h:
                return True   # 创建失败不阻塞正常连接
            if err == 5:      # ERROR_ACCESS_DENIED：互斥体由更高权限进程持有，不视为自己持有
                try:
                    k32.CloseHandle(h)
                except Exception:
                    pass
                return False
            if err != 183:    # 非 ERROR_ALREADY_EXISTS：本进程持有
                _ONLINE_MUTEX = h
                return True
            k32.CloseHandle(h)
            if time.time() >= deadline:
                return False
            time.sleep(0.25)
    except Exception:
        return True


def _release_online_mutex() -> None:
    global _ONLINE_MUTEX
    h, _ONLINE_MUTEX = _ONLINE_MUTEX, None
    if not h:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle(h)
    except Exception:
        pass


def ensure_online(wait_mutex: float = 45.0, force: bool = False) -> str:
    """确保当前在线（同一时间只允许一个检测/登录流程，避免并发互踢），返回本次结果文案。
    后台计划任务触发传 wait_mutex=0：已有检测在执行时直接跳过，不在有线抖动期间排队重复登录。
    force=True（手动「保存并测试连接」）：忽略 45 秒在线凭证缓存，实测当前链路。"""
    global _RUN_T0
    t_lock = time.time()
    if not _acquire_online_mutex(wait_sec=wait_mutex):
        log("已有连接检测在执行，跳过本次重复连接")
        return "已有连接检测在执行，请稍候"
    t_got = time.time()
    _RUN_T0 = t_got
    _TRACE.on = True
    tlog("========== 本轮联网检测开始（获取互斥锁耗时 %s，等待预算 %s） =========="
         % (_dur(t_got - t_lock), _dur(wait_mutex)))
    try:
        res = _ensure_online_locked(force=force)
        tlog("========== 本轮联网检测结束：%s（总耗时 %s） ==========" % (res, _dur(time.time() - t_got)))
        return res
    except Exception as e:
        tlog("========== 本轮联网检测异常：%s（总耗时 %s） ==========" % (e, _dur(time.time() - t_got)))
        raise
    finally:
        _TRACE.on = False
        _snapshot_write()
        _release_online_mutex()


_ONLINE_STAMP_TTL = 45.0  # 「同一 IP 刚实测确认外网连通」凭证有效期（秒）：仅用于合并连环重复触发
_BOOT_THRESHOLD = 180.0   # 系统启动 3 分钟内视为「开机/重启」
_REPEAT_WINDOW = 30.0     # 距上次运行 <30s 且期间未睡未重启、链路未变，视为「连环重复触发」


# ============ 状态存储：单一 last_state.json（链路快照 + 在线实测凭证，原子写） ============
def _state_path() -> str:
    return os.path.join(_DATA_DIR, "last_state.json")


def _tick_seconds() -> float:
    """系统运行时长秒数（GetTickCount64，不累计睡眠挂起时长）。"""
    try:
        return ctypes.windll.kernel32.GetTickCount64() / 1000.0
    except Exception:
        return time.time()


def _boot_seconds() -> float:
    return _tick_seconds()


def _state_read() -> dict:
    try:
        with open(_state_path(), "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _state_update(**kv) -> None:
    """读改写合并字段（调用点已持有联网互斥锁，无并发写冲突），原子替换避免半截文件。"""
    try:
        d = _state_read()
        d.update(kv)
        os.makedirs(_DATA_DIR, exist_ok=True)
        tmp = _state_path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        try:
            os.replace(tmp, _state_path())
        except OSError:
            with open(_state_path(), "w", encoding="utf-8") as f:
                json.dump(d, f)
    except OSError:
        pass


def _slept_since(ts: float, tick: float) -> bool:
    """判断自 (ts 墙钟, tick 系统运行时长) 之后系统是否发生过睡眠挂起（≥5s）。
    原理：睡眠期间墙钟 time.time() 照常流逝，而 GetTickCount64 不计睡眠时间，
    两者增量差显著大于 0 即说明中间睡过——比「IP 是否变化」准确得多（DHCP 重分同 IP、旧 IP 残留都不会误判）。"""
    wall_dt = time.time() - ts
    tick_dt = _tick_seconds() - tick
    return (wall_dt - tick_dt) > 5.0


def _link_snapshot():
    """当前链路快照：(有线 IP 元组, 无线 IP 或 None)。"""
    wired = tuple(sorted(ip for k, ip, _ in _link_entries() if k == "有线"))
    wifi = next((ip for k, ip, _ in _link_entries() if k == "无线"), None)
    return wired, wifi


def _snapshot_write() -> None:
    """记录本轮结束时的链路快照、时间戳与运行时长，供下次启动精确比对。"""
    try:
        wired, wifi = _link_snapshot()
        _state_update(ts=time.time(), tick=_tick_seconds(),
                      boot=time.time() - _boot_seconds(), wired=list(wired), wifi=wifi)
    except Exception:
        pass


def _online_stamp_hit(ip: str) -> bool:
    """在线实测凭证：45 秒内刚在同一 IP 实测外网 HTTP 通过，且期间未重启、未睡眠、IP 仍在。"""
    try:
        d = _state_read()
        if d.get("online_ip") != ip:
            return False
        ots = float(d.get("online_ts", 0) or 0)
        otick = float(d.get("online_tick", 0) or 0)
        age = time.time() - ots
        if not (0 <= age <= _ONLINE_STAMP_TTL):
            return False
        boot_wall = time.time() - _boot_seconds()
        if ots < boot_wall - 5.0:  # 上一次开机时留下的旧凭证（快速重启场景）
            return False
        if otick and _slept_since(ots, otick):  # 上次实测在线后系统睡过（短睡眠唤醒场景）
            return False
        return _ip_still_present(ip)
    except Exception:
        return False


def _online_stamp_write(ip: str) -> None:
    """仅在经本网卡真实探测到外网连通后写入，绝不因「接口返回 login_ok」单独盖章。"""
    _state_update(online_ip=ip, online_ts=time.time(), online_tick=_tick_seconds())


def _detect_scenario(force: bool):
    """判定本次触发场景，返回 (场景名, 是否登录前预探测)。
    场景优先级：手动 > 睡眠唤醒 > 开机重启 > 链路变化(插拔网线/切WiFi/WiFi开关) > 连环重复 > 普通自动。
    注意除 manual（手动测试）外，其余场景一律返回 probe=False（零公网预探直登）：
    真机实测「直登」仅需 50~120ms（已在线时服务器秒回 ip_already_online_error），
    而公网探测已在线要 ~136ms、未在线因 DNS 阻断要 ≥1.5s，预探测在速度上没有任何优势。"""
    if force:
        return "manual", True
    prev = _state_read()
    now = time.time()
    if not prev:
        return ("boot", False) if _boot_seconds() < _BOOT_THRESHOLD else ("fresh", False)
    pts = float(prev.get("ts", now) or now)
    ptick = float(prev.get("tick", _tick_seconds()) or _tick_seconds())
    if _slept_since(pts, ptick):
        return "wake", False
    prev_boot = float(prev.get("boot", now - _boot_seconds()) or (now - _boot_seconds()))
    boot_wall = now - _boot_seconds()
    if abs(boot_wall - prev_boot) > 10.0 or _boot_seconds() < _BOOT_THRESHOLD:
        return "boot", False
    prev_wired = tuple(sorted(prev.get("wired", [])))
    prev_wifi = prev.get("wifi")
    if _link_snapshot() != (prev_wired, prev_wifi):
        return "changed", False
    if 0 <= now - pts < _REPEAT_WINDOW:
        return "repeat", False
    return "normal", False


def _try_exit(kind: str, ip: str, ifidx: int, attempts: int = 2,
              allow_wifi_reset: bool = False, ssid: str = "", tried=None,
              force: bool = False, skip_stamp: bool = False, probe: bool = False,
              use_stamp: bool = True):
    """在指定网卡 (ip, ifidx) 上完成「就绪确认 → 登录 → 本机外网真通确认」。
    返回 (status, message)：status ∈ ('ok', 'fail', 'link_down')。
    tried 传入 set 时记录本次实际发起过登录的 (kind, ip)，供终检去重避免反复轰炸认证服务器。
    若 allow_wifi_reset 且认证显示成功但本机外网始终不通，自动关开一次 WiFi 无线电开关再试（模拟手动开关 WiFi 自愈）。
    use_stamp=True 且非 force 时先查在线实测凭证（须在 TCP 预检之前，命中即秒回，省一次 TCP 连接）；
    probe=True（手动测试）时登录前实测一次外网；其余自动场景零预探直接登录。"""
    t0 = time.time()
    tlog("开始处理%s出口 %s（ifIndex=%s，最多登录 %d 次，允许重置 WiFi=%s）"
         % (kind, ip, ifidx, attempts, "是" if allow_wifi_reset else "否"))
    if use_stamp and not force and not skip_stamp and _online_stamp_hit(ip):
        msg = "已在线，无需登录（%s %s）" % (kind, ip)
        log(msg)
        tlog("%s %s：命中在线实测凭证（未重启/未睡眠/IP未变），在预检前直接返回" % (kind, ip))
        return "ok", msg
    tlog("%s %s：认证服务器可达性预检开始（上限 %s）" % (kind, ip, _dur(14.0 if kind == "无线" else 3.0)))
    if not _wait_portal_ready(ip, ifidx, 14.0 if kind == "无线" else 3.0):
        log("%s %s 尚未连通认证服务器%s" % (kind, ip, "（链路已断开）" if not _ip_still_present(ip) else "（到认证页路径未就绪）"))
        tlog("%s %s 预检失败：%s（已用时 %s）"
             % (kind, ip, "链路已断开" if not _ip_still_present(ip) else "到认证页路径未就绪", _dur(time.time() - t0)))
        return ("link_down" if not _ip_still_present(ip) else "fail"), ""

    auth_rejected = False
    for attempt in range(attempts):
        tlog("%s %s：第 %d/%d 次登录尝试开始" % (kind, ip, attempt + 1, attempts))
        if not _link_still_valid(kind, ip):
            tlog("%s %s：链路地址已消失，判定 link_down（已用时 %s）" % (kind, ip, _dur(time.time() - t0)))
            return "link_down", ""
        # 手动测试 force/probe 先实测外网；其余自动场景零公网预探直登（已在线服务器 50~120ms 秒回 ip_already_online_error）
        if force or probe:
            p0 = time.time()
            tlog("%s %s：%s，先实测当前是否已在线" % (kind, ip, "手动测试模式" if force else "预探测模式"))
            if is_online(source_ip=ip, ifindex=ifidx):
                _online_stamp_write(ip)
                msg = "已在线，无需登录（%s %s）" % (kind, ip)
                log(msg)
                tlog("%s %s：检查结果=已在线，无需登录（检查耗时 %s）" % (kind, ip, _dur(time.time() - p0)))
                return "ok", msg
            tlog("%s %s：实测确认当前未在线，开始登录认证" % (kind, ip))
        else:
            tlog("%s %s：跳过登录前外网预探测，直接提交认证" % (kind, ip))
        if tried is not None:
            tried.add((kind, ip))
        global _LAST_LOGIN_ALREADY_ONLINE
        _LAST_LOGIN_ALREADY_ONLINE = False
        if login(source_ip=ip, ifindex=ifidx):
            # 认证通过后立即先探一次（通了零等待），之后每 0.5 秒经本机网卡确认一次外网放行（8 秒上限）
            tlog("%s %s：登录接口返回成功，开始确认本机外网放行（上限 8s，每 0.5s 探测一次）" % (kind, ip))
            t_ok = time.time()
            deadline = t_ok + 8.0
            nxt = 0.0  # 下一次“每秒播报”的时间点
            n_probe = 0
            while True:
                n_probe += 1
                p0 = time.time()
                if is_online(source_ip=ip, ifindex=ifidx):
                    _online_stamp_write(ip)
                    msg = ("已在线，外网已连通（%s %s）" if _LAST_LOGIN_ALREADY_ONLINE
                           else "登录成功，外网已连通（%s %s）") % (kind, ip)
                    log(msg)
                    tlog("%s %s：外网放行确认通过（第 %d 次确认，本次 %s，从登录成功起已等待 %s）"
                         % (kind, ip, n_probe, _dur(time.time() - p0), _dur(time.time() - t_ok)))
                    return "ok", msg
                el = time.time() - t_ok
                if time.time() >= deadline:
                    tlog("%s %s：外网放行确认超时（%s 内探测 %d 次均未通过）" % (kind, ip, _dur(8.0), n_probe))
                    break
                if el >= nxt:
                    tlog("%s %s：认证已受理，等待外网放行中：已等待 %.1fs / 8.0s，第 %d 次确认未通过（本次 %s）"
                         % (kind, ip, el, n_probe, _dur(time.time() - p0)))
                    nxt = el + 1.0
                time.sleep(0.5)
            log("认证已受理，但本机经%s %s 外网仍不通（第 %d/%d 次）" % (kind, ip, attempt + 1, attempts))
        else:
            err = (_LAST_LOGIN_ERR or "")
            tlog("%s %s：第 %d/%d 次登录未成功（错误码=%s）" % (kind, ip, attempt + 1, attempts, err or "未知"))
            if err in _AUTH_REJECT_ERRS:
                auth_rejected = True
            if not _link_still_valid(kind, ip):
                tlog("%s %s：登录失败后链路地址已消失，判定 link_down（已用时 %s）" % (kind, ip, _dur(time.time() - t0)))
                return "link_down", ""
        if attempt < attempts - 1:
            tlog("%s %s：1.5s 后进行下一次登录尝试" % (kind, ip))
            time.sleep(1.5)

    if allow_wifi_reset and kind == "无线" and not auth_rejected:
        # 只重置一次（递归时 allow_wifi_reset=False），避免密码错误或死循环反复开关 WiFi
        log("WiFi 认证后外网仍未放通，自动关闭并重新打开 WiFi 开关后重试（非禁用网卡）")
        tlog("准备重置 WiFi：关闭 WiFi 开关（认证未被账号密码拒绝，允许重置）")
        _wifi_off()
        tlog("WiFi 已关闭，等待 2.0s 后重新打开并连接")
        time.sleep(2.0)
        tlog("重新开启 WiFi 并连接 %s" % ssid)
        wk, wip = _wait_wifi(ssid)
        if wk == "无线" and wip:
            tlog("WiFi 重置后拿到无线地址 %s，开始新一轮登录尝试" % wip)
            return _try_exit("无线", wip, _ifindex_for_ip(wip), attempts=2,
                             allow_wifi_reset=False, ssid=ssid, tried=tried, force=force, skip_stamp=True, probe=False, use_stamp=False)
        tlog("WiFi 重置后未拿到可用无线地址，放弃重置重试")
    elif allow_wifi_reset and auth_rejected:
        tlog("账号密码被认证服务器拒绝（%s），跳过 WiFi 重置自愈" % (_LAST_LOGIN_ERR or "auth_rejected"))
    tlog("%s出口 %s 处理失败结束（本轮耗时 %s）" % (kind, ip, _dur(time.time() - t0)))
    return "fail", ""


def _ensure_online_locked(force: bool = False) -> str:
    global _BIND_IP, _BIND_IFIDX
    t0 = time.time()
    # 清空全局绑定，所有探测/登录都显式传入当前出口 (ip, ifindex)，不与界面状态线程共享可变全局
    _BIND_IP = ""
    _BIND_IFIDX = 0
    prefer_wifi = cfg.get("prefer") == "wifi"
    ssid = cfg.get("wifi_ssid") or "SWPU-EDU"

    scenario, probe = _detect_scenario(force)
    use_stamp = (scenario == "repeat")  # 只有连环重复触发场景允许用在线实测凭证跳过；开机/唤醒/插拔一律直登确认服务器状态
    tlog("本轮触发场景判定：%s（登录前预探测=%s，使用在线凭证=%s）"
         % (scenario, "是" if (probe or force) else "否", "是" if use_stamp else "否"))

    tlog("阶段 1：扫描本机可用出口（有线/无线，仅取链路已连接且地址为 Preferred 的网卡）")
    wired_now = next(((ip, idx) for k, ip, idx in _link_entries() if k == "有线"), None)
    tlog("阶段 1：扫描完成，有线出口=%s，偏好=%s"
         % (("%s（ifIndex=%s）" % (wired_now[0], wired_now[1])) if wired_now else "无",
            "WiFi 优先" if prefer_wifi else "有线优先"))

    # 有线优先且有线已在线：45 秒实测凭证内免探测直接关 WiFi；未命中凭证则不再做登录前在线预探测——
    # 开机/插线时链路大概率尚未认证，未认证校园网会阻断公网 DNS，预探测只会白等 1.5 秒+，直接进下方有线认证流程
    if not prefer_wifi and wired_now:
        wip, widx = wired_now
        if not force and use_stamp and _online_stamp_hit(wip):
            log("已在线，无需登录（有线 %s）" % wip)
            tlog("阶段 2：有线 %s 命中 45 秒在线实测凭证，跳过探测直接进入收尾关闭 WiFi" % wip)
            log("已连有线（%s），关闭 WiFi" % wip)
            _wifi_off()
            return "已在线，无需登录（有线 %s）" % wip
        tlog("阶段 2：有线 %s 未命中在线凭证，跳过登录前在线预探测，转入有线认证流程" % wip)
    elif not prefer_wifi:
        tlog("阶段 1：未检测到有线出口（未插网线或网线已断开），跳过有线快速通道")

    def _close_wifi_if_confirmed(msg: str) -> str:
        if not prefer_wifi:
            # 必须在确认有线真实可用之后才关 WiFi，绝不因有线闪一下就把无线掐掉
            log("已连有线，确认外网连通后关闭 WiFi")
            tlog("收尾：有线外网已确认连通，开始关闭 WiFi 开关")
            _wifi_off()
        return msg

    tried = set()  # 本轮已尝试过登录的 (kind, ip)，终检时避免对刚失败的链路重复轰炸认证服务器

    def _try_wifi_all() -> str:
        wip, widx = _find_kind_ip("无线")
        if wip:
            tlog("无线流程：检测到现有无线连接 %s（ifIndex=%s），直接尝试该无线出口" % (wip, widx))
            st, msg = _try_exit("无线", wip, widx, attempts=2, allow_wifi_reset=True, ssid=ssid, tried=tried, force=force, probe=probe, use_stamp=use_stamp)
            return msg if st == "ok" else ""
        log("未检测到可用无线连接，开启 WiFi 并连接 %s" % ssid)
        tlog("无线流程：当前无无线地址，准备开启 WiFi 开关并连接 %s" % ssid)
        wk, wip = _wait_wifi(ssid)
        if wk == "无线" and wip:
            tlog("无线流程：WiFi 已拿到地址 %s，开始在该无线出口上登录" % wip)
            st, msg = _try_exit("无线", wip, _ifindex_for_ip(wip), attempts=3,
                                allow_wifi_reset=True, ssid=ssid, tried=tried, force=force, probe=probe, use_stamp=use_stamp)
            if st == "ok":
                return msg
            tlog("无线流程：WiFi 出口登录未成功（status=%s）" % st)
        else:
            tlog("无线流程：开启 WiFi 后未拿到可用的无线地址，无线流程结束")
        return ""

    if not prefer_wifi:
        if wired_now:
            wip, widx = wired_now
            # 先确认有线 IP 连续 2 秒稳定未闪断，再尝试有线登录；失败立即回退 WiFi（期间 WiFi 保持开启）
            tlog("阶段 2：有线 %s 正在闪断排查：连续 2 秒检查地址保持不消失" % wip)
            if _link_stable("有线", wip, 2.0):
                tlog("阶段 3：有线链路稳定通过，开始在有线 %s 上认证" % wip)
                st, msg = _try_exit("有线", wip, widx, attempts=2, allow_wifi_reset=False, ssid=ssid, tried=tried, force=force, probe=probe, use_stamp=use_stamp)
                if st == "ok":
                    tlog("阶段 3：有线认证成功，准备收尾")
                    return _close_wifi_if_confirmed(msg)
                tlog("阶段 3：有线认证未成功（status=%s），转入无线兜底" % st)
            else:
                tlog("阶段 2：有线链路不稳定（地址闪断或网线断开），不走有线认证")
            log("有线链路抖动或暂不可达，启用无线兜底（不关闭 WiFi）")
        else:
            log("有线不可用（未插网线或网线已断开），切换到 WiFi 尝试连接")
        tlog("阶段 4：进入无线兜底流程")
        wmsg = _try_wifi_all()
        if wmsg:
            return wmsg
    else:
        tlog("阶段 2：偏好为 WiFi 优先，直接进入无线流程")
        wmsg = _try_wifi_all()
        if wmsg:
            return wmsg
        tlog("阶段 4：WiFi 未成功，尝试有线兜底")
        for k, lip, lidx in _link_entries():
            if k == "有线":
                tlog("阶段 4：发现有线 %s，尝试有线登录" % lip)
                st, msg = _try_exit("有线", lip, lidx, attempts=2, tried=tried, force=force, probe=probe, use_stamp=use_stamp)
                if st == "ok":
                    return msg

    # 放弃前两端终检：先对所有出口快速查一次是否已在线（另一端忙活期间链路可能已恢复）；
    # 再只对本环节尚未尝试过登录的新出口补一次短尝试，两端都不行才放弃（不对刚失败的 IP 反复重登）。
    entries = _link_entries()
    if entries:
        tlog("阶段 5：主流程未成功，放弃前终检：先快速检查当前出口 %s 是否已在线"
             % "、".join("%s %s" % (k, lip) for k, lip, _ in entries))
    else:
        tlog("阶段 5：主流程未成功，放弃前终检：当前没有任何可用出口")
    for k, lip, lidx in entries:
        p0 = time.time()
        if is_online(source_ip=lip, ifindex=lidx):
            _online_stamp_write(lip)
            msg = "已在线，无需登录（%s %s）" % (k, lip)
            log(msg)
            tlog("阶段 5：终检发现在线出口 %s %s（检查耗时 %s）" % (k, lip, _dur(time.time() - p0)))
            if k == "有线":
                return _close_wifi_if_confirmed(msg)
            return msg
    if entries:
        tlog("阶段 5：快速终检均未在线，对尚未尝试过登录的出口补一次短尝试（已尝试过：%s）"
             % ("、".join("%s %s" % (k, lip) for k, lip in sorted(tried)) or "无"))
    for want_kind in (("无线", "有线") if prefer_wifi else ("有线", "无线")):
        for k, lip, lidx in entries:
            if k != want_kind or (k, lip) in tried:
                continue
            tlog("阶段 5：补登尝试 %s %s（attempts=1）" % (k, lip))
            st, msg = _try_exit(k, lip, lidx, attempts=1, allow_wifi_reset=False, ssid=ssid, tried=tried, force=force, probe=probe, use_stamp=use_stamp)
            if st == "ok":
                if k == "有线":
                    return _close_wifi_if_confirmed(msg)
                return msg
    if entries:
        log("有线和无线两端均已尝试但未成功，暂时放弃，等待下次网络事件触发")
        tlog("========== 结论：有线和无线均已尝试但未成功，暂时放弃（本轮累计 %s） ==========" % _dur(time.time() - t0))
        return "多次登录未成功，请检查账号密码、无线信号或网线连接（详见日志）"
    log("有线和无线两端均无可用出口，本次放弃，等待下次触发（插网线或开 WiFi 会自动再试）")
    tlog("========== 结论：未检测到可用网卡（有线/无线），本次放弃（本轮累计 %s） ==========" % _dur(time.time() - t0))
    return "未检测到可用网卡（有线/无线），请检查连接后重试"


# ============ Windows 右下角系统通知（Shell_NotifyIcon 气泡，无 GUI 依赖） ============
_NIF_MESSAGE, _NIF_INFO = 0x1, 0x10
_NIM_ADD, _NIM_MODIFY, _NIM_DELETE = 0x0, 0x1, 0x2
_NIIF_INFO, _NIIF_ERROR = 0x1, 0x3
_HWND_MESSAGE = -3
_TOAST_WNDPROC = None  # 回调必须全局保活，防止被 GC 后窗口回调失效


class _NOTIFYICONDATA(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", ctypes.c_wchar * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", ctypes.c_wchar * 256),
        ("uTimeout", wintypes.UINT),
        ("szInfoTitle", ctypes.c_wchar * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_ubyte * 16),
        ("hBalloonIcon", wintypes.HICON),
    ]


class _WNDCLASS(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", ctypes.c_void_p),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


def notify(title, msg, kind="info"):
    """右下角系统通知（Win10/11 官方 toast 通道，气泡方案兜底）。

    仅后台自动连接场景调用；接口异常或无交互桌面时静默忽略，不影响登录主流程。
    """
    try:
        ensure_aumid()
        if not _toast_ps(title, msg):
            _toast(title, msg, _NIIF_ERROR if kind == "error" else _NIIF_INFO)
    except Exception:
        pass


_AUMID = "登录器.CampusLogin"


def _exe_path():
    """当前 exe 路径：frozen 为自身 exe；源码运行回退同目录 exe，否则脚本本身"""
    if getattr(sys, "frozen", False):
        return os.path.abspath(sys.executable)
    cand = os.path.join(os.path.dirname(os.path.abspath(__file__)), "登录器.exe")
    if os.path.exists(cand):
        return cand
    return os.path.abspath(__file__)


def ensure_aumid():
    """注册 AppUserModelID：无身份的程序在 Win10/11 上发 toast 会被系统丢弃。

    写入 HKCU，无需管理员权限；重复调用幂等。
    """
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER,
                              r"Software\Classes\AppUserModelId\%s" % _AUMID) as k:
            winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, "校园网自动登录器")
            # IconUri 指向 exe 自身（系统会提取 exe 图标；打包后始终有效）
            winreg.SetValueEx(k, "IconUri", 0, winreg.REG_SZ,
                              "file:///" + _exe_path().replace("\\", "/"))
    except Exception:
        pass


def _toast_ps(title, msg):
    """经 PowerShell WinRT 发 toast（Windows 通知中心的官方通道）。

    返回 True 表示已成功投递；失败返回 False 由气泡方案兜底。
    """
    def esc(s):
        return str(s).replace("'", "''").replace("\r", " ").replace("\n", " ")

    script = (
        "$ErrorActionPreference='Stop';"
        "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;"
        "$tpl=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
        "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
        "$xs=$tpl.GetElementsByTagName('text');"
        "$xs.Item(0).AppendChild($tpl.CreateTextNode('%s'))|Out-Null;" % esc(title)
        + "$xs.Item(1).AppendChild($tpl.CreateTextNode('%s'))|Out-Null;" % esc(msg)
        + "$doc=New-Object Windows.Data.Xml.Dom.XmlDocument;"
        "$doc.LoadXml($tpl.GetXml());"
        "$tn=New-Object Windows.UI.Notifications.ToastNotification($doc);"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('%s').Show($tn);" % _AUMID
    )
    b64 = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-EncodedCommand", b64],
            creationflags=0x08000000,  # CREATE_NO_WINDOW，避免黑框闪现
            timeout=15,
        )
        return r.returncode == 0
    except Exception:
        return False


def _toast(title, msg, icon):
    global _TOAST_WNDPROC
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32
    # WPARAM/LPARAM 不解释内容，用 c_void_p 避免无符号大值溢出报错
    wndproc = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                                 ctypes.c_void_p, ctypes.c_void_p)
    # 同样固定 DefWindowProcW 的签名，否则默认按 32 位 int 转换会溢出
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT,
                                      ctypes.c_void_p, ctypes.c_void_p]
    user32.DefWindowProcW.restype = ctypes.c_ssize_t
    cls = "LoginToastHost"
    hinst = kernel32.GetModuleHandleW(None)
    wc = _WNDCLASS()
    _TOAST_WNDPROC = wndproc(user32.DefWindowProcW)
    wc.lpfnWndProc = ctypes.cast(_TOAST_WNDPROC, ctypes.c_void_p)
    wc.hInstance = hinst
    wc.lpszClassName = cls
    if not user32.RegisterClassW(ctypes.byref(wc)):
        return  # 类已存在或注册失败，放弃本次通知
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    hwnd = user32.CreateWindowExW(0, cls, cls, 0, 0, 0, 0, 0,
                                  _HWND_MESSAGE, None, hinst, None)
    if not hwnd:
        return
    nid = _NOTIFYICONDATA()
    nid.cbSize = ctypes.sizeof(_NOTIFYICONDATA)
    nid.hWnd = hwnd
    nid.uID = 1
    nid.uFlags = _NIF_MESSAGE
    nid.uCallbackMessage = 0x400 + 1
    if not shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid)):
        user32.DestroyWindow(hwnd)
        return
    nid.uFlags = _NIF_INFO
    nid.szInfo = msg[:255]
    nid.szInfoTitle = title[:63]
    nid.dwInfoFlags = icon
    shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(nid))
    # 消息泵保持约 9 秒，让通知完整展示后清理图标
    msg = wintypes.MSG()
    deadline = time.time() + 9
    while time.time() < deadline:
        while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        time.sleep(0.05)
    shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(nid))
    user32.DestroyWindow(hwnd)


# ============ 配置窗口（简洁卡片式，跟随系统明暗主题） ============
FONT = "Microsoft YaHei UI"

_PALETTES = {
    # 极简黑白（豆包式）：按豆包桌面端实际取色 —— 内容区纯黑 #000、侧栏 #0F0F0F、
    # 标题栏 #212121、卡片/输入框/气泡 #181818–#1A1A1A、描边 #292929、白字 + 灰层次
    "dark": {
        "bg": "#000000", "side": "#0F0F0F", "cap": "#212121", "side_act": "#181818",
        "inp": "#1A1A1A", "inp_f": "#242424",
        "line": "#292929", "txt": "#F2F2F2", "muted": "#A3A3A3", "dim": "#6B6B6B",
        "acc": "#FFFFFF", "acc_d": "#E6E6E6", "acc_p": "#CFCFCF", "acc_fg": "#000000",
        "btn": "#1A1A1A", "btn_f": "#262626", "btn_p": "#303030", "btn_txt": "#EDEDED",
        "ok": "#FFFFFF", "err": "#FF6B6B",
        # 状态胶囊：在线绿 / 离线红（深色底用更柔亮、不过曝的绿红，避免刺眼）
        "online": "#30D158", "offline": "#FF6B6B",
    },
    "light": {
        "bg": "#FFFFFF", "side": "#F7F7F7", "cap": "#F2F2F2", "side_act": "#EBEBEB",
        "inp": "#F4F4F4", "inp_f": "#EBEBEB",
        "line": "#E3E3E3", "txt": "#111111", "muted": "#767676", "dim": "#A6A6A6",
        "acc": "#111111", "acc_d": "#2B2B2B", "acc_p": "#3D3D3D", "acc_fg": "#FFFFFF",
        "btn": "#F2F2F2", "btn_f": "#E6E6E6", "btn_p": "#DADADA", "btn_txt": "#111111",
        "ok": "#111111", "err": "#DC2626",
        # 状态胶囊：浅色底用略深一档的绿红，保证在浅灰胶囊上的可读性
        "online": "#15803D", "offline": "#DC2626",
    },
}


def system_theme() -> str:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            v, _ = winreg.QueryValueEx(k, "AppsUseLightTheme")
        return "light" if v else "dark"
    except OSError:
        return "dark"


_THEME = os.environ.get("LOGIN_UI_THEME") or system_theme()
if _THEME not in _PALETTES:
    _THEME = "dark"
P = _PALETTES[_THEME]

# 运营商中文显示 ↔ 深澜协议值（取自学校门户登录页真实选项）
_DOMAIN_TO_CN = {"@dxwx": "电信", "@lt": "联通", "@yd": "移动无线",
                 "@ydyx": "移动有线", "@stu": "学生", "@tch": "教师"}
_CN_TO_DOMAIN = {"电信": "@dxwx", "联通": "@lt", "移动无线": "@yd",
                 "移动有线": "@ydyx", "学生": "@stu", "教师": "@tch"}


def enable_dpi_awareness():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass


def _set_titlebar_dark(root, dark: bool):
    """深/浅色标题栏：Win10 20H1+ 用 DWM 属性 20/19；Win11 22H2+ 再把标题栏/文字/边框配色对齐当前主题"""
    try:
        try:
            hwnd = int(root.wm_frame(), 16)
        except Exception:
            hwnd = 0
        if not hwnd:
            hwnd = ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
        v = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):
            ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(v), ctypes.sizeof(v))
        try:
            if sys.getwindowsversion().build >= 22621:
                def _colorref(hx):
                    c = hx.lstrip("#")
                    return (int(c[0:2], 16) | (int(c[2:4], 16) << 8)
                            | (int(c[4:6], 16) << 16))
                cap = ctypes.c_int(_colorref(P.get("cap") or P["side"]))
                txt = ctypes.c_int(_colorref(P["txt"]))
                bd = ctypes.c_int(_colorref(P["line"]))
                # 35=DWMWA_CAPTION_COLOR 36=DWMWA_TEXT_COLOR 34=DWMWA_BORDER_COLOR
                dwm = ctypes.windll.dwmapi.DwmSetWindowAttribute
                dwm(hwnd, 35, ctypes.byref(cap), ctypes.sizeof(cap))
                dwm(hwnd, 36, ctypes.byref(txt), ctypes.sizeof(txt))
                dwm(hwnd, 34, ctypes.byref(bd), ctypes.sizeof(bd))
        except Exception:
            pass
    except Exception:
        pass


def _hex_mix(c1, c2, t):
    a = tuple(int(c1[i:i + 2], 16) for i in (1, 3, 5))
    b = tuple(int(c2[i:i + 2], 16) for i in (1, 3, 5))
    return "#%02X%02X%02X" % tuple(round(x + (y - x) * t) for x, y in zip(a, b))


# ============ 自绘标题栏：去掉原生标题栏（保留系统阴影 / 圆角 / 任务栏 / 最大化动画） ============
_WM_NCCALCSIZE = 0x0083
_WM_GETMINMAXINFO = 0x0024
_WM_NCLBUTTONDOWN = 0x00A1
_WM_NCLBUTTONDBLCLK = 0x00A3
_GWLP_WNDPROC = -4
_SWP_FRAMECHANGED = 0x0020 | 0x0002 | 0x0004 | 0x0001  # FRAMECHANGED|NOSIZE|NOMOVE|NOZORDER
_LRESULT = ctypes.c_ssize_t
_WNDPROC_T = ctypes.WINFUNCTYPE(_LRESULT, wintypes.HWND, wintypes.UINT,
                                wintypes.WPARAM, wintypes.LPARAM)


class _NCCALCSIZE_PARAMS(ctypes.Structure):
    _fields_ = [("rgrc", wintypes.RECT * 3), ("lppos", ctypes.c_void_p)]


class _MINMAXINFO(ctypes.Structure):
    _fields_ = [("ptReserved", wintypes.POINT), ("ptMaxSize", wintypes.POINT),
                ("ptMaxPosition", wintypes.POINT), ("ptMinTrackSize", wintypes.POINT),
                ("ptMaxTrackSize", wintypes.POINT)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]


_FRAME_PROC = None       # WNDPROC 回调必须全局保活，防止被 GC 后窗口回调失效
_FRAME_OLD_PROC = None


def _frame_hwnd(root):
    try:
        hwnd = int(root.wm_frame(), 16)
        if hwnd:
            return hwnd
    except Exception:
        pass
    try:
        return ctypes.windll.user32.GetParent(root.winfo_id()) or root.winfo_id()
    except Exception:
        return 0


def _frame_extents():
    """Tk 给原生顶层窗口额外算上的系统边框尺寸 (fx, fy)：无边框后 root.geometry 仍会按它放大，
    所以需要精确外框尺寸时先减掉（宽高）或直接用 SetWindowPos 校正。"""
    try:
        r = wintypes.RECT(0, 0, 0, 0)
        ctypes.windll.user32.AdjustWindowRectEx(ctypes.byref(r), 0x00CF0000, False, 0)
        return r.right - r.left, r.bottom - r.top
    except Exception:
        return 0, 0


def _frame_rect(root):
    """顶层窗口在屏幕上的真实矩形 (x, y, w, h)（裁掉原生标题栏后即可见区域）"""
    try:
        hwnd = _frame_hwnd(root)
        r = wintypes.RECT()
        ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(r))
        return r.left, r.top, r.right - r.left, r.bottom - r.top
    except Exception:
        return root.winfo_rootx(), root.winfo_rooty(), root.winfo_width(), root.winfo_height()


def _monitor_rects(hmon):
    """返回 (显示器全区域, 工作区)，均为 (l, t, r, b)；失败返回 (None, None)"""
    try:
        mi = _MONITORINFO()
        mi.cbSize = ctypes.sizeof(_MONITORINFO)
        if not ctypes.windll.user32.GetMonitorInfoW(hmon, ctypes.byref(mi)):
            return None, None
        m = (mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right, mi.rcMonitor.bottom)
        w = (mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom)
        return m, w
    except Exception:
        return None, None


def _work_rect_for_window(hwnd):
    try:
        hmon = ctypes.windll.user32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
        return _monitor_rects(hmon)[1]
    except Exception:
        return None


def _work_rect_for_point(x, y):
    try:
        hmon = ctypes.windll.user32.MonitorFromPoint(wintypes.POINT(int(x), int(y)), 2)
        return _monitor_rects(hmon)[1]
    except Exception:
        return None


def _install_custom_frame(root) -> bool:
    """裁掉 Tk 顶层窗口的原生标题栏（WM_NCCALCSIZE 返回 0）：内容区从窗口最上沿开始铺，
    窗口仍是系统原生框架（阴影、Win11 圆角、任务栏、最小化动画照常）；最大化时把客户区
    限制在显示器工作区，不遮挡任务栏。其余消息全部交还 Tk 原窗口过程。"""
    global _FRAME_PROC, _FRAME_OLD_PROC
    if sys.platform != "win32" or _FRAME_PROC is not None:
        return False
    user32 = ctypes.windll.user32
    hwnd = _frame_hwnd(root)
    if not hwnd:
        return False
    user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
    user32.SetWindowLongPtrW.restype = ctypes.c_void_p
    user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                                       wintypes.WPARAM, wintypes.LPARAM]
    user32.CallWindowProcW.restype = _LRESULT
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = _LRESULT
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.ShowWindow.restype = wintypes.BOOL
    user32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user32.ScreenToClient.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
    user32.IsZoomed.argtypes = [wintypes.HWND]
    user32.IsZoomed.restype = wintypes.BOOL
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = _LRESULT
    user32.ReleaseCapture.argtypes = []
    user32.ReleaseCapture.restype = wintypes.BOOL

    def _proc(h, msg, wp, lp):
        try:
            if msg == _WM_NCCALCSIZE and wp:
                if user32.IsZoomed(h):
                    hmon = user32.MonitorFromWindow(h, 2)
                    wr = _monitor_rects(hmon)[1]
                    if wr:
                        p = ctypes.cast(lp, ctypes.POINTER(_NCCALCSIZE_PARAMS)).contents
                        p.rgrc[0].left, p.rgrc[0].top = wr[0], wr[1]
                        p.rgrc[0].right, p.rgrc[0].bottom = wr[2], wr[3]
                return 0
            if msg == _WM_GETMINMAXINFO:
                res = user32.CallWindowProcW(_FRAME_OLD_PROC, h, msg, wp, lp)
                hmon = user32.MonitorFromWindow(h, 2)
                mr, wr = _monitor_rects(hmon)
                if mr and wr:
                    mi = ctypes.cast(lp, ctypes.POINTER(_MINMAXINFO)).contents
                    mi.ptMaxPosition.x = wr[0] - mr[0]
                    mi.ptMaxPosition.y = wr[1] - mr[1]
                    mi.ptMaxSize.x = wr[2] - wr[0]
                    mi.ptMaxSize.y = wr[3] - wr[1]
                return res
        except Exception:
            pass
        return user32.CallWindowProcW(_FRAME_OLD_PROC, h, msg, wp, lp)

    proc = _WNDPROC_T(_proc)
    old = user32.SetWindowLongPtrW(hwnd, _GWLP_WNDPROC, ctypes.cast(proc, ctypes.c_void_p))
    if not old:
        return False
    _FRAME_PROC, _FRAME_OLD_PROC = proc, old
    user32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, _SWP_FRAMECHANGED)
    return True


def _native_frame_loop(root, hit):
    """无边框窗口的原生拖动/缩放入口（Electron / VS Code 等无边框窗口同款）：
    在 Tk 的按下事件里 ReleaseCapture 后把 WM_NCLBUTTONDOWN 交给顶层窗口过程，
    由 Windows 自己跑移动/缩放循环（DWM 合成、丝滑不掉帧、自带 Aero Snap 贴边与双击最大化），
    Python/Tk 在这期间不再逐帧 geometry 重排。"""
    try:
        if sys.platform != "win32":
            return False
        hwnd = _frame_hwnd(root)
        if not hwnd:
            return False
        user32 = ctypes.windll.user32
        user32.ReleaseCapture.argtypes = []
        user32.ReleaseCapture.restype = wintypes.BOOL
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.PostMessageW.restype = wintypes.BOOL
        user32.ReleaseCapture()
        # 必须用 PostMessage 异步投递：若在 Tk 回调里同步 SendMessage 进入系统模态循环，
        # Tcl 内部再回调 Python 会和 ctypes 释放的 GIL 冲突（Python 3.14 会直接崩）。
        # 投递后立即返回 Tk 主循环，由 Tk 自己的消息泵进入原生移动/缩放循环
        user32.PostMessageW(hwnd, _WM_NCLBUTTONDOWN, int(hit), 0)
        return True
    except Exception:
        return False


_TB_H = 36        # 自绘标题栏高度（px）
_TB_BTN_W = 46    # 窗口控制按钮宽度（高 = 标题栏高度）


def _round_rect(cv, x1, y1, x2, y2, r, **kw):
    """在 Canvas 上画圆角矩形（arc + rectangle 组合）"""
    cv.create_arc(x1, y1, x1 + 2 * r, y1 + 2 * r, start=90, extent=90, outline="",
                  fill=kw.get("fill", P["inp"]))
    cv.create_arc(x2 - 2 * r, y1, x2, y1 + 2 * r, start=0, extent=90, outline="",
                  fill=kw.get("fill", P["inp"]))
    cv.create_arc(x2 - 2 * r, y2 - 2 * r, x2, y2, start=270, extent=90, outline="",
                  fill=kw.get("fill", P["inp"]))
    cv.create_arc(x1, y2 - 2 * r, x1 + 2 * r, y2, start=180, extent=90, outline="",
                  fill=kw.get("fill", P["inp"]))
    cv.create_rectangle(x1 + r, y1, x2 - r, y2, fill=kw.get("fill", P["inp"]), outline="")
    cv.create_rectangle(x1, y1 + r, x2, y2 - r, fill=kw.get("fill", P["inp"]), outline="")


class _RoundedCard(tk.Canvas):
    """圆角矩形数据卡片：小灰标题 + 白色粗体数值"""

    def __init__(self, parent, title, var, height=58):
        super().__init__(parent, width=1, height=height, bg=P["bg"], highlightthickness=0, bd=0)
        self._title, self._var, self._h = title, var, height
        var.trace_add("write", lambda *_: self._draw())
        self.bind("<Configure>", lambda _e: self._draw())
        self._draw()

    def _draw(self, *_):
        w = self.winfo_width()
        if w <= 4:
            return
        self.delete("all")
        _round_rect(self, 1, 1, w - 1, self._h - 1, 10, fill=P["inp"])
        self.create_text(14, 17, text=self._title, fill=P["muted"], font=(FONT, 8), anchor="w")
        self.create_text(14, 38, text=self._var.get(), fill=P["txt"], font=(FONT, 10, "bold"), anchor="w")


class _RNav(tk.Canvas):
    """圆角矩形导航项：选中白色竖条 + 高亮底，hover 微亮"""

    def __init__(self, parent, text, cmd, height=36):
        super().__init__(parent, height=height, bg=P["side"], highlightthickness=0, bd=0)
        self._text, self._cmd, self._h = text, cmd, height
        self.active = False
        self._hover = False
        self.bind("<Button-1>", lambda _e: cmd())
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<Configure>", lambda _e: self._draw())
        self._draw()

    def _enter(self, _e):
        self._hover = True
        self._draw()

    def _leave(self, _e):
        self._hover = False
        self._draw()

    def set_active(self, on):
        self.active = on
        self._draw()

    def _draw(self, *_):
        w = self.winfo_width()
        if w <= 4:
            return
        self.delete("all")
        if self.active or self._hover:
            _round_rect(self, 0, 0, w, self._h, 9, fill=P["side_act"])
        if self.active:
            # 左侧圆角竖条（深色主题纯白 / 浅色主题纯黑）
            _round_rect(self, 7, 10, 11, self._h - 10, 2, fill=P["acc"])
        color = P["txt"] if (self.active or self._hover) else P["muted"]
        self.create_text(24 if not self.active else 20, self._h / 2, text=self._text,
                         fill=color, font=(FONT, 10, "bold") if self.active else (FONT, 10),
                         anchor="w")


class _GlassScrollbar(tk.Canvas):
    """磨砂玻璃滚动条（全局统一）：透明轨道 + 半透明白色圆角胶囊 thumb。

    仿 Win11 亚克力质感：thumb 用前景色与轨道色按透明度混合，hover/拖动逐级变亮，
    内容无需滚动时自动隐藏。"""

    def __init__(self, parent, command, width=10):
        super().__init__(parent, width=width, bg=P["inp"], highlightthickness=0, bd=0)
        self.command = command
        self._first, self._last = 0.0, 1.0
        self._hover = self._drag = self._idle = False
        self._drag_off = 0
        self._idle_job = None
        self.bind("<Configure>", lambda _e: self._draw())
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<Button-1>", self._press)
        self.bind("<B1-Motion>", self._motion)
        self.bind("<ButtonRelease-1>", self._release)
        self._draw()

    def _enter(self, _e):
        self._hover = True
        self._wake()
        self._draw()

    def _leave(self, _e):
        self._hover = False
        self._drag = False
        self._arm_idle()
        self._draw()

    def _wake(self):
        """滚动条活动时恢复高亮，并重置淡隐计时"""
        self._idle = False
        self._arm_idle()

    def _arm_idle(self):
        # 闲置 1.8 秒后 thumb 变淡（微信式 overlay 滚动条）
        try:
            if self._idle_job:
                self.after_cancel(self._idle_job)
        except Exception:
            pass
        self._idle_job = self.after(1800, self._fade)

    def _fade(self):
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        self._idle = True
        self._draw()

    def _release(self, _e):
        self._drag = False
        self._draw()

    def set(self, first, last):
        self._first, self._last = max(0.0, float(first)), min(1.0, float(last))
        self._wake()
        self._draw()

    def _thumb_range(self):
        h = self.winfo_height()
        y0 = int(self._first * h)
        y1 = int(self._last * h)
        if y1 - y0 < 28:
            mid = (y0 + y1) / 2
            y0, y1 = int(mid - 14), int(mid + 14)
        return y0, y1

    def _thumb_color(self):
        # 磨砂玻璃：以文字色按透明度叠加在轨道色上（深色=向白混合，浅色=向黑混合）
        # 拖动 52% → hover 40% → 常态 28% → 闲置 14%
        base = tuple(int(P["inp"][i:i + 2], 16) for i in (1, 3, 5))
        tgt = tuple(int(P["txt"][i:i + 2], 16) for i in (1, 3, 5))
        if self._drag:
            t = 0.52
        elif self._hover:
            t = 0.40
        elif self._idle:
            t = 0.14
        else:
            t = 0.28
        col = tuple(round(c + (g - c) * t) for c, g in zip(base, tgt))
        return "#%02X%02X%02X" % col

    def _draw(self, *_):
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w <= 2 or self._last - self._first >= 0.999:
            return
        y0, y1 = self._thumb_range()
        if y1 - y0 < 10:
            return
        _round_rect(self, 1, y0, w - 1, y1, max(3, w / 2 - 1), fill=self._thumb_color())

    def _press(self, e):
        self._wake()
        y0, y1 = self._thumb_range()
        if y0 <= e.y <= y1:
            self._drag = True
            self._drag_off = e.y - y0
            self._draw()
        elif e.y < y0:
            self.command("scroll", -1, "pages")
        else:
            self.command("scroll", 1, "pages")

    def _motion(self, e):
        if not self._drag:
            return
        h = self.winfo_height()
        y0, y1 = self._thumb_range()
        th = y1 - y0
        frac = (e.y - self._drag_off) / max(1.0, h - th)
        self.command("moveto", max(0.0, min(1.0, frac)))


class _RoundBtn(tk.Canvas):
    """Canvas 自绘圆角按钮：hover 变色、按下变深、点击执行命令（QQ 按钮三段反馈）"""

    def __init__(self, parent, text, cmd, primary=False, danger=False, width=110, height=34):
        super().__init__(parent, width=width, height=height, bg=P["bg"],
                         highlightthickness=0, bd=0)
        self._text, self._cmd = text, cmd
        self._bw, self._bh = width, height
        if danger:
            self.fill = P["err"]
            self.hover = _blend_hex(P["err"], "#FFFFFF", 0.16)
            self.press = _blend_hex(P["err"], "#000000", 0.18)
            self.fg = "#FFFFFF"
        elif primary:
            self.fill = P["acc"]
            self.hover = P["acc_d"]
            self.press = P["acc_p"]
            self.fg = P["acc_fg"]
        else:
            self.fill = P["btn"]
            self.hover = P["btn_f"]
            self.press = P["btn_p"]
            self.fg = P["btn_txt"]
        self._hover = False
        self.bind("<Button-1>", lambda _e: cmd())
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        # 注意：<Button-1> 与 <ButtonPress-1> 是同一事件，必须 add="+" 追加，
        # 否则按下态绑定会覆盖上面的点击命令
        self.bind("<ButtonPress-1>", self._press, add="+")
        self.bind("<ButtonRelease-1>", self._release)
        self._draw(self.fill)

    def _enter(self, _e):
        self._hover = True
        self._draw(self.hover)

    def _leave(self, _e):
        self._hover = False
        self._draw(self.fill)

    def _press(self, _e):
        self._draw(self.press)

    def _release(self, _e):
        self._draw(self.hover if self._hover else self.fill)

    def set_text(self, text):
        self._text = text
        self._draw(self.hover if self._hover else self.fill)

    def _draw(self, fill):
        self.delete("all")
        w, h, r = self._bw, self._bh, 12
        self.create_arc(0, 0, 2 * r, 2 * r, start=90, extent=90, fill=fill, outline="")
        self.create_arc(w - 2 * r, 0, w, 2 * r, start=0, extent=90, fill=fill, outline="")
        self.create_arc(w - 2 * r, h - 2 * r, w, h, start=270, extent=90, fill=fill, outline="")
        self.create_arc(0, h - 2 * r, 2 * r, h, start=180, extent=90, fill=fill, outline="")
        self.create_rectangle(r, 0, w - r, h, fill=fill, outline="")
        self.create_rectangle(0, r, w, h - r, fill=fill, outline="")
        self.create_text(w / 2, h / 2, text=self._text, fill=self.fg,
                         font=(FONT, 10, "bold"))


def _apply_round_corner(root):
    """Win11 大圆角窗口（DWM 属性，系统级圆角 + 阴影）"""
    if sys.getwindowsversion().build < 22000:
        return
    try:
        hwnd = int(root.wm_frame(), 16)
        # DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2
        pref = ctypes.c_int(2)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(pref), ctypes.sizeof(pref))
    except Exception:
        pass


def _blend_hex(c1, c2, t):
    a = tuple(int(c1[i:i + 2], 16) for i in (1, 3, 5))
    b = tuple(int(c2[i:i + 2], 16) for i in (1, 3, 5))
    return "#%02X%02X%02X" % tuple(round(x + (y - x) * t) for x, y in zip(a, b))


# ============ 无边框窗口 + 自绘标题栏（仿豆包 / 网易云） ============
# 思路：保留系统窗口样式（WS_CAPTION/WS_THICKFRAME），仅拦截 WM_NCCALCSIZE 让客户区铺满整窗，
# 再拦截 WM_NCHITTEST 把顶部区域当作系统标题栏 —— 这样原生贴边分屏、双击最大化、拖拽、阴影、
# Win11 圆角、任务栏按钮全部保留，界面上却没有那条系统标题栏。
_WM_NCCALCSIZE = 0x0083
_WM_NCHITTEST = 0x0084
_WM_NCDESTROY = 0x0082
_HTCLIENT, _HTCAPTION = 1, 2
_HTLEFT, _HTRIGHT, _HTTOP, _HTTOPLEFT, _HTTOPRIGHT = 10, 11, 12, 13, 14
_HTBOTTOM, _HTBOTTOMLEFT, _HTBOTTOMRIGHT = 15, 16, 17
_GWLP_WNDPROC = -4
_WINBTN_CELL = 42
_WINBTN_H = 30
_WINBTN_W = _WINBTN_CELL * 3


class _NCCALCSIZE_PARAMS(ctypes.Structure):
    _fields_ = [("rgrc", wintypes.RECT * 3), ("lppos", ctypes.c_void_p)]


class _MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]


_WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                              wintypes.WPARAM, wintypes.LPARAM)
_U32 = ctypes.windll.user32
_U32.CallWindowProcW.restype = ctypes.c_ssize_t
_U32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM]
_U32.DefWindowProcW.restype = ctypes.c_ssize_t
_U32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
_U32.SetWindowLongPtrW.restype = ctypes.c_void_p
_U32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
_U32.GetClientRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
_U32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
_U32.ScreenToClient.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.POINT)]
_U32.IsZoomed.argtypes = [wintypes.HWND]
_U32.IsZoomed.restype = wintypes.BOOL
_U32.MonitorFromWindow.argtypes = [wintypes.HWND, wintypes.DWORD]
_U32.MonitorFromWindow.restype = wintypes.HANDLE
_U32.GetMonitorInfoW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_MONITORINFO)]
_U32.GetMonitorInfoW.restype = wintypes.BOOL
_U32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
                              ctypes.c_int, ctypes.c_int, wintypes.UINT]
_U32.SetWindowPos.restype = wintypes.BOOL

_FRAMELESS = {}       # wrapper hwnd -> 状态（drag_h / resizable / border / exclude）
_FRAMELESS_PROC = None  # 回调必须全局保活，防止被 GC


def _frameless_hittest(hwnd, lparam, st):
    x = ctypes.c_short(lparam & 0xFFFF).value
    y = ctypes.c_short((lparam >> 16) & 0xFFFF).value
    pt = wintypes.POINT(x, y)
    _U32.ScreenToClient(hwnd, ctypes.byref(pt))
    rc = wintypes.RECT()
    _U32.GetClientRect(hwnd, ctypes.byref(rc))
    w, h = rc.right, rc.bottom
    if w <= 0 or h <= 0:
        return None
    zoomed = bool(_U32.IsZoomed(hwnd))
    if st.get("resizable", True) and not zoomed:
        b = int(st.get("border", 6))
        left, right = pt.x < b, pt.x >= w - b
        top, bottom = pt.y < b, pt.y >= h - b
        if top and left:
            return _HTTOPLEFT
        if top and right:
            return _HTTOPRIGHT
        if bottom and left:
            return _HTBOTTOMLEFT
        if bottom and right:
            return _HTBOTTOMRIGHT
        if left:
            return _HTLEFT
        if right:
            return _HTRIGHT
        if top:
            return _HTTOP
        if bottom:
            return _HTBOTTOM
    if st.get("drag_h", 0) and pt.y < int(st["drag_h"]):
        for r in st.get("exclude", ()):
            if r[0] <= pt.x < r[2] and r[1] <= pt.y < r[3]:
                return _HTCLIENT  # 右上角窗口按钮区域：交给 Tk 处理点击
        return _HTCAPTION
    return None


def _frameless_proc_impl(hwnd, msg, wp, lp):
    st = _FRAMELESS.get(int(hwnd or 0))
    try:
        if st is not None:
            if msg == _WM_NCCALCSIZE:
                if wp:
                    # 最大化时客户区铺满显示器工作区，避免无边框后盖住任务栏/超出屏幕
                    if _U32.IsZoomed(hwnd):
                        params = ctypes.cast(lp, ctypes.POINTER(_NCCALCSIZE_PARAMS))
                        mon = _U32.MonitorFromWindow(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
                        mi = _MONITORINFO()
                        mi.cbSize = ctypes.sizeof(_MONITORINFO)
                        if _U32.GetMonitorInfoW(mon, ctypes.byref(mi)):
                            params.contents.rgrc[0] = mi.rcWork
                    return 0
                rc = wintypes.RECT()
                if _U32.GetWindowRect(hwnd, ctypes.byref(rc)):
                    ctypes.cast(lp, ctypes.POINTER(wintypes.RECT)).contents = rc
                return 0
            if msg == _WM_NCHITTEST:
                res = _frameless_hittest(hwnd, lp, st)
                if res is not None:
                    return res
            if msg == _WM_NCDESTROY:
                old = st.get("old")
                r = (_U32.CallWindowProcW(old, hwnd, msg, wp, lp) if old
                     else _U32.DefWindowProcW(hwnd, msg, wp, lp))
                _FRAMELESS.pop(int(hwnd), None)
                return r
        old = st.get("old") if st else None
        if old:
            return _U32.CallWindowProcW(old, hwnd, msg, wp, lp)
        return _U32.DefWindowProcW(hwnd, msg, wp, lp)
    except Exception:
        try:
            old = (st or {}).get("old")
            if old:
                return _U32.CallWindowProcW(old, hwnd, msg, wp, lp)
        except Exception:
            pass
        return 0


def _activate_frameless(win, drag_h=64, resizable=True, border=6):
    """把 Tk 顶层窗口（Tk/Toplevel）变成「无系统标题栏、顶部自绘可拖拽」样式。
    返回状态 dict（用于后续更新 exclude 区域），失败返回 None（不影响原窗口使用）。"""
    global _FRAMELESS_PROC
    try:
        win.update_idletasks()
        hwnd = int(win.wm_frame(), 16)
        if not hwnd:
            return None
        if int(hwnd) in _FRAMELESS:      # 已处理过：直接返回原状态，避免二次子类化造成递归
            return _FRAMELESS[int(hwnd)]
        if _FRAMELESS_PROC is None:
            _FRAMELESS_PROC = _WNDPROC(_frameless_proc_impl)
        st = {"drag_h": int(drag_h), "resizable": bool(resizable), "border": int(border),
              "exclude": [], "proc": _FRAMELESS_PROC}
        old = _U32.SetWindowLongPtrW(hwnd, _GWLP_WNDPROC,
                                     ctypes.cast(_FRAMELESS_PROC, ctypes.c_void_p))
        if not old:
            return None
        st["old"] = old
        _FRAMELESS[int(hwnd)] = st
        # 若窗口此前已被映射/算过边框，需要强制重算一次非客户区，标题栏才会立刻消失
        _U32.SetWindowPos(hwnd, 0, 0, 0, 0, 0, _SWP_FRAMECHANGED)
        return st
    except Exception:
        return None


def _set_frameless_rect(win, x, y, w, h):
    """给无边框顶层窗口设置精确外框（Tk 的 geometry 会额外叠加系统边框，导致弹窗偏大/偏移）"""
    try:
        hwnd = int(win.wm_frame(), 16)
        if hwnd:
            _U32.SetWindowPos(hwnd, 0, int(x), int(y), int(w), int(h),
                              0x0004 | 0x0010 | 0x0020)  # NOZORDER|NOACTIVATE|FRAMECHANGED
            return True
    except Exception:
        pass
    try:
        win.geometry("%dx%d+%d+%d" % (int(w), int(h), int(x), int(y)))
    except Exception:
        pass
    return False


def _frameless_exclude_widget(win, widget, pad=2):
    """把某个控件所在矩形登记为「可点击区」，顶部拖拽热区在这里不拦截鼠标。"""
    try:
        win.update_idletasks()
        st = _FRAMELESS.get(int(win.wm_frame(), 16))
        if not st:
            return
        x1 = widget.winfo_rootx() - win.winfo_rootx() - pad
        y1 = widget.winfo_rooty() - win.winfo_rooty() - pad
        x2 = x1 + widget.winfo_width() + 2 * pad
        y2 = y1 + widget.winfo_height() + 2 * pad
        st["exclude"] = [(x1, y1, x2, y2)]
    except Exception:
        pass


def _draw_logo_mark(cv, x, y, size, tags=None):
    """应用标志：圆角方块里一个粗体 D（深色主题白底黑 D，浅色主题黑底白 D）。"""
    r = max(5, int(size * 0.28))
    _round_rect(cv, x, y, x + size, y + size, r, fill=P["acc"])
    cv.create_text(x + size / 2.0, y + size / 2.0 + 1, text="D", fill=P["acc_fg"],
                   font=(FONT, max(8, int(size * 0.58)), "bold"), tags=tags)


class _WindowControls(tk.Canvas):
    """右上角自绘窗口按钮：最小化 / 最大化（还原）/ 关闭，细线图标 + 悬停底色。"""

    def __init__(self, parent, on_min, on_max, on_close, bg):
        super().__init__(parent, width=_WINBTN_W, height=_WINBTN_H, bg=bg,
                         highlightthickness=0, bd=0)
        self._on_min, self._on_max, self._on_close = on_min, on_max, on_close
        self._hover = -1
        self._maximized = False
        self.bind("<Motion>", self._motion)
        self.bind("<Leave>", self._leave)
        self.bind("<Button-1>", self._click)
        self._draw()

    def set_maximized(self, on: bool):
        on = bool(on)
        if on != self._maximized:
            self._maximized = on
            self._draw()

    def _idx(self, x):
        i = int(x // _WINBTN_CELL)
        return i if 0 <= i < 3 else -1

    def _motion(self, e):
        i = self._idx(e.x)
        if i != self._hover:
            self._hover = i
            self.configure(cursor="hand2" if i >= 0 else "arrow")
            self._draw()

    def _leave(self, _e):
        if self._hover != -1:
            self._hover = -1
            self.configure(cursor="arrow")
            self._draw()

    def _click(self, e):
        i = self._idx(e.x)
        if i == 0:
            self._on_min()
        elif i == 1:
            self._on_max()
        elif i == 2:
            self._on_close()

    def _draw(self, *_):
        cv = self
        cv.delete("all")
        cy = _WINBTN_H // 2
        for i in range(3):
            cx = i * _WINBTN_CELL + _WINBTN_CELL // 2
            hovered = (self._hover == i)
            fill = None
            fg = P["txt"]
            if hovered:
                if i == 2:
                    fill = "#C42B1C"
                    fg = "#FFFFFF"
                else:
                    fill = P["btn_f"]
            if fill:
                _round_rect(cv, i * _WINBTN_CELL + 4, 3, (i + 1) * _WINBTN_CELL - 4,
                            _WINBTN_H - 3, 7, fill=fill)
            if i == 0:  # 最小化：一条细横线
                cv.create_line(cx - 5, cy, cx + 5, cy, fill=fg, width=1.5, capstyle="round")
            elif i == 1:  # 最大化 / 还原
                if self._maximized:
                    cv.create_rectangle(cx - 2, cy - 5, cx + 5, cy + 2,
                                        outline=fg, width=1.4, fill=P["bg"] if self._hover != i else P["btn_f"])
                    cv.create_rectangle(cx - 5, cy - 2, cx + 2, cy + 5,
                                        outline=fg, width=1.4, fill=P["bg"] if self._hover != i else P["btn_f"])
                else:
                    cv.create_rectangle(cx - 5, cy - 5, cx + 5, cy + 5, outline=fg, width=1.4)
            else:  # 关闭：×
                cv.create_line(cx - 5, cy - 5, cx + 5, cy + 5, fill=fg, width=1.5, capstyle="round")
                cv.create_line(cx + 5, cy - 5, cx - 5, cy + 5, fill=fg, width=1.5, capstyle="round")


class _DialogClose(tk.Canvas):
    """弹窗右上角自绘关闭按钮（细线 ×，悬停红底白叉）。"""

    def __init__(self, parent, cmd, bg):
        super().__init__(parent, width=36, height=28, bg=bg, highlightthickness=0, bd=0)
        self._cmd = cmd
        self._hover = False
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<Button-1>", lambda _e: self._cmd())
        self._draw()

    def _enter(self, _e):
        self._hover = True
        self.configure(cursor="hand2")
        self._draw()

    def _leave(self, _e):
        self._hover = False
        self.configure(cursor="arrow")
        self._draw()

    def _draw(self):
        self.delete("all")
        w, h = 36, 28
        if self._hover:
            _round_rect(self, 3, 2, w - 3, h - 2, 7, fill="#C42B1C")
        fg = "#FFFFFF" if self._hover else P["txt"]
        cx, cy = w // 2, h // 2
        self.create_line(cx - 4.5, cy - 4.5, cx + 4.5, cy + 4.5, fill=fg, width=1.4, capstyle="round")
        self.create_line(cx + 4.5, cy - 4.5, cx - 4.5, cy + 4.5, fill=fg, width=1.4, capstyle="round")


def _load_win_state():
    """读取记忆的窗口尺寸/位置（用户拖拽过的），返回 (w, h, x, y)，无记录时对应项为 0/None"""
    try:
        with open(_WIN_STATE, "r", encoding="utf-8") as f:
            d = json.load(f)
        return (int(d.get("w", 0)), int(d.get("h", 0)),
                d.get("x"), d.get("y"))
    except Exception:
        return 0, 0, None, None


# ============ 开机自动连接（一键计划任务） ============
_AUTOSTART_TASK = "校园网登录器"
_LEGACY_TASKS = ("登录器",)  # 早期版本遗留的普通权限同名任务：会抢互斥锁且无权开关 WiFi 无线电，发现即清理

_AUTOSTART_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>登录器：登录时、网络接通或断开时、睡眠唤醒时触发一次。在线即退出，需要登录时登录一次。</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>__USER__</UserId>
    </LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="3" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10001)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="1" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>__USER__</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>__RUNLEVEL__</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"__CMD__"</Command>
      <Arguments>__ARGS__</Arguments>
    </Exec>
  </Actions>
</Task>
"""


def _autostart_cmd():
    """计划任务要执行的命令与参数（打包后是自身 exe，源码运行回退到同目录 exe 或解释器+脚本）"""
    if getattr(sys, "frozen", False):
        return sys.executable, "--headless"
    cand = os.path.join(os.path.dirname(os.path.abspath(__file__)), "登录器.exe")
    if os.path.exists(cand):
        return cand, "--headless"
    return sys.executable, '"%s" --headless' % os.path.abspath(__file__)


def autostart_enabled():
    """查询「校园网登录器」计划任务是否存在"""
    try:
        r = _run_hidden(["schtasks", "/query", "/tn", _AUTOSTART_TASK], timeout=8)
        return r.returncode == 0
    except Exception:
        return False


def _task_xml() -> str:
    """读取当前计划任务 XML；不存在返回空串。
    schtasks 输出是控制台 OEM 编码（中文路径为 GBK），按 UTF-8 解会把路径解成乱码，
    导致 _task_matches_exe 恒为 False、每次启动都重复弹 UAC 重注册任务。"""
    try:
        r = _run_hidden(["schtasks", "/query", "/tn", _AUTOSTART_TASK, "/xml"], timeout=8)
        if r.returncode != 0:
            return ""
        raw = r.stdout or b""
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return raw.decode("utf-16", "replace")
        if raw[:3] == b"\xef\xbb\xbf":
            return raw.decode("utf-8-sig", "replace")
        try:
            return raw.decode("oem")
        except (UnicodeDecodeError, LookupError):
            return raw.decode("mbcs", "replace")
    except Exception:
        return ""


def _task_exe() -> str:
    """计划任务里登记的可执行文件路径（去掉外层引号）。"""
    m = re.search(r"<Command>(.*?)</Command>", _task_xml(), re.S)
    return m.group(1).strip().strip('"') if m else ""


def _task_has_wake_trigger() -> bool:
    """计划任务是否已包含「睡眠唤醒」事件触发器。"""
    return "Power-Troubleshooter" in _task_xml()


def _task_has_disconnect_trigger() -> bool:
    """计划任务是否已包含「网络断开(10001)」触发器（拔网线即时触发，不必等连上别的网才响应）。"""
    xml = _task_xml()
    return "10001" in xml


def _cleanup_legacy_tasks() -> None:
    """清理旧版遗留的普通权限计划任务，避免它与最高权限任务同时触发、抢互斥锁。"""
    for name in _LEGACY_TASKS:
        try:
            q = _run_hidden(["schtasks", "/query", "/tn", name], timeout=8)
            if q.returncode == 0:
                d = _run_hidden(["schtasks", "/delete", "/tn", name, "/f"], timeout=10)
                if d.returncode == 0:
                    log("已清理旧版遗留计划任务：%s" % name)
        except Exception:
            pass


def _norm_path(p: str) -> str:
    try:
        return os.path.normcase(os.path.normpath(os.path.abspath(p))) if p else ""
    except Exception:
        return ""


def _task_matches_exe() -> bool:
    """计划任务指向的程序是否就是当前 exe（只读一次 XML）。"""
    try:
        cur = sys.executable if getattr(sys, "frozen", False) else ""
        if not cur:
            return False
        info = _parse_task_xml(_task_xml())
        return bool(info["exe_norm"]) and info["exe_norm"] == _norm_path(cur)
    except Exception:
        return False


def autostart_is_high() -> bool:
    """计划任务是否以最高权限运行（决定后台能否自动开启 WiFi 无线电）。"""
    return "HighestAvailable" in _task_xml()


def _task_stamp_path() -> str:
    return os.path.join(_DATA_DIR, "task_verify.json")


def _expected_task_target() -> str:
    return _norm_path(_autostart_cmd()[0])


def _parse_task_xml(xml: str) -> dict:
    """从一份 XML 文本里一次性解析全部字段，避免反复启动 schtasks /query /xml 子进程"""
    info = {"exists": bool(xml), "is_high": False, "has_wake": False,
            "has_disconnect": False, "exe": "", "exe_norm": ""}
    if not xml:
        return info
    m = re.search(r"<Command>(.*?)</Command>", xml, re.S)
    exe = m.group(1).strip().strip('"') if m else ""
    info["exe"] = exe
    info["exe_norm"] = _norm_path(exe)
    info["is_high"] = "HighestAvailable" in xml
    info["has_wake"] = "Power-Troubleshooter" in xml
    info["has_disconnect"] = "10001" in xml
    return info


def _read_task_stamp():
    """读取首次启动核验通过的本地标记；版本、当前程序路径或任务目标路径变化时失效。
    命中标记意味着本版本已在本机核验过计划任务配置，后续运行不再查 schtasks。"""
    try:
        with open(_task_stamp_path(), "r", encoding="utf-8") as f:
            d = json.load(f)
        if not isinstance(d, dict) or d.get("v") != APP_VERSION:
            return None
        cur = _norm_path(sys.executable if getattr(sys, "frozen", False) else "SRC")
        if d.get("cur_exe") != cur:
            return None
        if _norm_path(d.get("task_exe")) != _expected_task_target():
            return None
        return d
    except Exception:
        return None


def _write_task_stamp(info: dict) -> None:
    try:
        if not info.get("exists"):
            return
        os.makedirs(_DATA_DIR, exist_ok=True)
        d = {
            "v": APP_VERSION,
            "cur_exe": _norm_path(sys.executable if getattr(sys, "frozen", False) else "SRC"),
            "task_exe": info.get("exe_norm", ""),
            "high": bool(info.get("is_high") and info.get("has_wake") and info.get("has_disconnect")),
            "ts": time.time(),
        }
        old_uac = 0.0
        try:
            old = _read_task_stamp()
            if old:
                old_uac = float(old.get("uac_ts") or 0.0)
        except Exception:
            pass
        d["uac_ts"] = old_uac
        tmp = "%s.%d.tmp" % (_task_stamp_path(), os.getpid())
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, _task_stamp_path())
    except Exception:
        pass


def _record_uac_attempt() -> None:
    """记录一次交互式 UAC 升级提示时间（用户点「否」后 24 小时内不再自动反复弹，避免打扰）。"""
    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        d = {
            "v": APP_VERSION,
            "cur_exe": _norm_path(sys.executable if getattr(sys, "frozen", False) else "SRC"),
            "task_exe": _expected_task_target(),
            "high": False,
            "ts": time.time(),
            "uac_ts": time.time(),
        }
        tmp = "%s.%d.tmp" % (_task_stamp_path(), os.getpid())
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, _task_stamp_path())
    except Exception:
        pass


def _clear_task_stamp() -> None:
    try:
        p = _task_stamp_path()
        if os.path.exists(p):
            os.remove(p)
    except OSError:
        pass


def _task_needs_update(info: dict) -> bool:
    if not info["exists"] or not info["is_high"] or not info["has_wake"] or not info["has_disconnect"]:
        return True
    # 只有计划任务指向的 exe 已不存在时才需要重注册（防止任务指向被删除的文件）。
    # 不因「从另一个副本/位置打开」就重注册——用户可能在项目目录、发布目录、安装目录各有同版本 exe，
    # 若每次从不同位置打开都把任务改指过去，会来回重注册、且删掉某目录后任务就失效。
    target = info["exe"]
    if target and not os.path.exists(target):
        return True
    return False


def _run_autostart_task() -> bool:
    """非管理员双击时：直接触发已注册的最高权限计划任务执行一次检测（免 UAC）。
    已核验标记存在时只做 1 次 schtasks /run；无标记时也只读一次 XML（原先要串行跑 4 次 schtasks）。"""
    try:
        stamp = _read_task_stamp()
        if stamp is not None:
            if not stamp.get("high"):
                return False
            target = stamp.get("task_exe", "")
            if not target or not os.path.exists(target):
                return False
            r = _run_hidden(["schtasks", "/run", "/tn", _AUTOSTART_TASK], timeout=10)
            if r.returncode != 0:
                _clear_task_stamp()  # 任务被外部删除或失效：清标记，下次重新核验
                return False
            return True
        info = _parse_task_xml(_task_xml())
        if not info["exists"] or not info["is_high"]:
            return False
        target = info["exe"]
        if not target or not os.path.exists(target):
            return False
        r = _run_hidden(["schtasks", "/run", "/tn", _AUTOSTART_TASK], timeout=10)
        if r.returncode == 0:
            if info["has_wake"] and info["has_disconnect"]:
                _write_task_stamp(info)
            return True
        return False
    except Exception:
        return False


def _elevate_self(arg: str) -> bool:
    """弹一次 UAC，以管理员身份重启自身并附带指定参数（授权一次，之后静默）。"""
    try:
        if getattr(sys, "frozen", False):
            exe, params = sys.executable, arg
        else:
            cand = os.path.join(os.path.dirname(os.path.abspath(__file__)), "登录器.exe")
            if os.path.exists(cand):
                exe, params = cand, arg
            else:
                exe, params = sys.executable, '"%s" %s' % (os.path.abspath(__file__), arg)
        if not exe:
            return False
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                          ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        ret = shell32.ShellExecuteW(None, "runas", exe, params, None, 0)
        return bool(ret) and ret > 32  # ShellExecute 返回值 >32 表示成功启动
    except Exception:
        return False


def _elevate_to_register() -> bool:
    """弹一次 UAC，以管理员身份重启自身完成最高权限任务注册（授权一次，之后静默）。"""
    return _elevate_self("--register-task")


def _elevate_headless() -> bool:
    """双击启动且非管理员时：弹一次 UAC，以管理员身份静默执行一次完整检测（可开关无线网卡）。"""
    return _elevate_self("--headless")


def _is_admin() -> bool:
    """当前进程是否具备管理员权限（决定能否注册最高权限计划任务、开启 WiFi 无线电）。"""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _register_autostart(cmd, args, user, runlevel) -> bool:
    """按指定权限级别注册计划任务，返回是否成功。"""
    def esc(s):
        return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace('"', "&quot;"))

    xml = (_AUTOSTART_XML
           .replace("__USER__", esc(user))
           .replace("__CMD__", esc(cmd))
           .replace("__ARGS__", esc(args))
           .replace("__RUNLEVEL__", runlevel))
    # 带 pid 的唯一临时文件名：避免 GUI 线程与提权后的 --register-task 进程同时写同一个文件
    path = os.path.join(tempfile.gettempdir(), "校园网登录器任务_%d.xml" % os.getpid())
    # schtasks 解析 XML 需 UTF-16（带 BOM），UTF-8 会报“无法切换编码/文档语法”错误
    with open(path, "w", encoding="utf-16") as f:
        f.write(xml)
    try:
        r = _run_hidden(["schtasks", "/create", "/tn", _AUTOSTART_TASK,
                         "/xml", path, "/f"], timeout=20)
        return r.returncode == 0
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def autostart_set(enabled: bool):
    """一键开启/关闭「开机自动连接」计划任务，返回 (成功与否, 提示语)"""
    try:
        if enabled:
            _cleanup_legacy_tasks()
            cmd, args = _autostart_cmd()
            user = "%s\\%s" % (os.environ.get("USERDOMAIN", "") or ".",
                               os.environ.get("USERNAME", ""))
            # 管理员：直接注册最高权限任务（后台才能开启 WiFi 无线电）；失败回退普通权限
            ok = False
            if _is_admin() and _register_autostart(cmd, args, user, "HighestAvailable"):
                ok = True
            elif _register_autostart(cmd, args, user, "LeastPrivilege"):
                ok = True
            if ok:
                # 注册完成后立刻核验一次并落盘标记，后续运行直接走零查询快速通道
                info = _parse_task_xml(_task_xml())
                _write_task_stamp(info)
                return True, "已开启：开机 / 联网 / 睡眠唤醒时自动检测并登录（含自动连接 WiFi）"
            _clear_task_stamp()
            return False, "注册失败，请以管理员身份运行本程序后再试"
        else:
            r = _run_hidden(["schtasks", "/delete", "/tn", _AUTOSTART_TASK, "/f"], timeout=20)
            if r.returncode != 0:
                return False, "关闭失败，请以管理员身份运行本程序后再试"
            _clear_task_stamp()
            return True, "已关闭：不再自动登录"
    except Exception as e:
        return False, "操作失败：%s" % e


def ensure_autostart():
    """开机自动连接任务自检：只在首次启动（无本地核验标记）或版本/路径变化时执行一次并写标记。
    标记有效期间直接返回，0 次 schtasks 查询，绝不拖慢后台自动认证。"""
    try:
        if _read_task_stamp() is not None:
            return
        _cleanup_legacy_tasks()
        info = _parse_task_xml(_task_xml())
        if not info["exists"]:
            autostart_set(True)
            return
        if _is_admin() and _task_needs_update(info):
            autostart_set(True)
            return
        _write_task_stamp(info)
    except Exception:
        pass


def _ensure_autostart_interactive():
    """交互式启动自检：首次启动核验一次；有最高权限有效标记时立即返回（0 子进程、不弹 UAC）。"""
    try:
        stamp = _read_task_stamp()
        if stamp is not None and stamp.get("high"):
            return
        if stamp is not None and (time.time() - float(stamp.get("uac_ts") or 0.0) < 86400):
            return  # 24 小时内已提示过一次 UAC（用户可能点了否），冷却期内不查不弹
        _cleanup_legacy_tasks()
        info = _parse_task_xml(_task_xml())
        if info["exists"] and not _task_needs_update(info):
            _write_task_stamp(info)
            return
        if _is_admin():
            autostart_set(True)
        else:
            # 非管理员需要提权升级：首次弹 UAC；若用户点过「否」，24 小时内不再每次开界面都弹
            last_uac = float((stamp or {}).get("uac_ts") or 0.0)
            if time.time() - last_uac >= 86400:
                _record_uac_attempt()
                _elevate_to_register()
    except Exception:
        pass


def uninstall_cleanup():
    """卸载清理：删除「校园网登录器」计划任务 + 清空数据目录。返回清理项列表（供日志）。"""
    done = []
    _clear_task_stamp()
    _cleanup_legacy_tasks()
    try:
        r = _run_hidden(["schtasks", "/delete", "/tn", _AUTOSTART_TASK, "/f"], timeout=15)
        done.append("计划任务" if r.returncode == 0 else "计划任务(不存在)")
    except Exception:
        pass
    try:
        if os.path.isdir(_DATA_DIR):
            shutil.rmtree(_DATA_DIR, ignore_errors=True)
        if not os.path.isdir(_DATA_DIR):
            done.append("数据目录")
    except Exception:
        pass
    return done


def stage_uninstall():
    """生成隐藏批处理：等本进程退出后删除自身 exe（运行中的 exe 无法直接删除），脚本自删。"""
    try:
        exe = _exe_path()
        bat = os.path.join(tempfile.gettempdir(),
                           "登录器_卸载_%d.bat" % int(time.time() * 1000))
        cmd = "\r\n".join([
            "@echo off",
            'set "EXE=%s"' % exe,
            "set N=40",
            ":loop",
            'del /f /q "%EXE%" >nul 2>&1',
            'if not exist "%EXE%" goto done',
            "set /a N-=1",
            "if %N% leq 0 goto done",
            "timeout /t 1 /nobreak >nul",
            "goto loop",
            ":done",
            'start /b "" cmd /c del "%~f0" >nul 2>&1',
            "exit /b",
            "",
        ])
        with open(bat, "w", encoding="mbcs", errors="replace") as f:
            f.write(cmd)
        subprocess.Popen(["cmd.exe", "/c", bat],
                         creationflags=0x08000000,  # CREATE_NO_WINDOW
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, close_fds=True)
        return True
    except Exception:
        return False


class _UpdateDialog:
    """更新进度小窗：沿用主界面的视觉语言（黑白极简 + 圆角 + 反色进度条）"""

    W = 460
    HEAD_H = 96
    BAR_H = 10

    def __init__(self, parent, new_ver: str, on_cancel=None):
        self._parent = parent
        self._on_cancel = on_cancel
        self._frac = 0.0
        self._state = "downloading"
        self._new_ver = new_ver
        self.top = tk.Toplevel(parent)
        self.top.withdraw()
        self.top.title(APP_NAME + " · 正在更新")
        self.top.configure(bg=P["bg"])
        self.top.resizable(False, False)
        self.top.transient(parent)
        try:
            _set_window_icon(self.top)
        except Exception:
            pass
        self.top.protocol("WM_DELETE_WINDOW", self._cancel)

        # 顶部头图：进度图标 + 标题 + 副标题（极简黑白纯色，与主界面同一套配色）
        self.head = tk.Canvas(self.top, width=self.W, height=self.HEAD_H, bg=P["bg"],
                              highlightthickness=0, bd=0)
        self.head.pack(fill="x")
        self.head.bind("<Configure>", lambda _e: self._draw_head())
        self.head.configure(cursor="arrow")
        self.head.bind("<ButtonPress-1>", lambda _e: _native_frame_loop(self.top, _HTCAPTION))

        # 主体：状态行 + 进度条 + 下载明细（大小 / 百分比）
        body = tk.Frame(self.top, bg=P["bg"])
        body.pack(fill="x", padx=28, pady=(2, 16))
        self.lbl_sub = tk.Label(body, text="正在下载更新包…", bg=P["bg"], fg=P["muted"],
                                font=(FONT, 9), anchor="w")
        self.lbl_sub.pack(fill="x")

        self.bar = tk.Canvas(body, width=self.W - 56, height=self.BAR_H, bg=P["bg"],
                             highlightthickness=0, bd=0)
        self.bar.pack(fill="x", pady=(9, 0))
        self.bar.bind("<Configure>", lambda _e: self._draw_bar())

        row = tk.Frame(body, bg=P["bg"])
        row.pack(fill="x", pady=(8, 0))
        self.lbl_detail = tk.Label(row, text="准备下载…", bg=P["bg"], fg=P["dim"],
                                   font=(FONT, 9), anchor="w")
        self.lbl_detail.pack(side="left")
        self.lbl_pct = tk.Label(row, text="0%", bg=P["bg"], fg=P["txt"],
                                font=(FONT, 11, "bold"), anchor="e")
        self.lbl_pct.pack(side="right")

        # 底部操作栏：分割线 + 右对齐按钮
        tk.Frame(self.top, bg=P["line"], height=1).pack(fill="x")
        foot = tk.Frame(self.top, bg=P["bg"])
        foot.pack(fill="x", padx=28, pady=(14, 16))
        self.btn_cancel = _RoundBtn(foot, "取消", self._cancel, primary=False,
                                    width=108, height=34)
        self.btn_cancel.pack(side="right")

        # 右上角自绘关闭按钮（窗口无系统标题栏）
        self.btn_close = _DialogClose(self.top, self._cancel, bg=P["bg"])
        self.btn_close.place(relx=1.0, x=-10, y=10, anchor="ne")

        # 居中加入父窗口
        self.top.update_idletasks()
        w = self.W
        h = self.top.winfo_reqheight()
        try:
            px, py = parent.winfo_x(), parent.winfo_y()
            pw, ph = parent.winfo_width(), parent.winfo_height()
        except tk.TclError:
            px = py = pw = ph = 0
        if pw > w and ph > h and px != 0:
            x = px + (pw - w) // 2
            y = py + (ph - h) // 2
        else:
            x = (parent.winfo_screenwidth() - w) // 2
            y = (parent.winfo_screenheight() - h) // 3
        self.top.geometry("%dx%d+%d+%d" % (w, h, x, y))
        _activate_frameless(self.top, drag_h=self.HEAD_H, resizable=False)
        _set_frameless_rect(self.top, x, y, w, h)
        self.top.deiconify()
        self.top.lift()
        # 窗口映射后再套系统外观：映射前 Tk 的外层 hwnd 还没定型，主题色设置会落空
        self.top.after(30, self._apply_native_style)
        self.top.after(40, lambda: _frameless_exclude_widget(self.top, self.btn_close))
        self.top.after(220, self._apply_native_style)
        self.top.after(240, lambda: _frameless_exclude_widget(self.top, self.btn_close))

    def _apply_native_style(self):
        try:
            if not self.top.winfo_exists():
                return
        except tk.TclError:
            return
        _set_titlebar_dark(self.top, _THEME == "dark")
        _apply_round_corner(self.top)

    def _draw_head(self, *_):
        try:
            w = self.head.winfo_width()
        except tk.TclError:
            return
        if w <= 4:
            return
        cv = self.head
        cv.delete("all")
        h = self.HEAD_H
        # 极简黑白：纯色头图 + 底部细分隔线（不再使用蓝色渐变）
        cv.create_line(0, h - 1, w, h - 1, fill=P["line"])
        # 图标块：圆角方块 + 下载箭头（完成时同样反色：底=强调色，图形=对比色）
        done = self._state == "done"
        chip = P["ok"] if done else P["acc"]
        # 两套主题里 ok 与 acc 同色（深色=纯白底、浅色=纯黑底），图形统一用对比色
        glyph = P["acc_fg"]
        x0, y0 = 28, (h - 40) // 2
        x1, y1 = x0 + 40, y0 + 40
        _round_rect(cv, x0, y0, x1, y1, 11, fill=chip)
        cx, cy = (x0 + x1) // 2, (y0 + y1) // 2
        if done:
            cv.create_line(cx - 9, cy + 1, cx - 3, cy + 7, cx + 9, cy - 7,
                           fill=glyph, width=3, joinstyle="round", capstyle="round")
        else:
            cv.create_line(cx, cy - 8, cx, cy + 7, fill=glyph, width=3, capstyle="round")
            cv.create_line(cx - 7, cy, cx, cy + 7, cx + 7, cy,
                           fill=glyph, width=3, joinstyle="round", capstyle="round")
        cv.create_text(x1 + 16, y0 + 10, text="发现新版本 v" + self._new_ver, anchor="w",
                       fill=P["txt"], font=(FONT, 13, "bold"))
        cv.create_text(x1 + 16, y0 + 33, text="校园网自动连接 · 更新完成后自动重启", anchor="w",
                       fill=P["muted"], font=(FONT, 9))

    def _cancel(self):
        if self._state == "downloading" and self._on_cancel:
            self._on_cancel()

    def set_cancelling(self):
        self.lbl_sub.configure(text="正在取消…")
        self.btn_cancel.set_text("取消中…")

    def set_progress(self, got: int, total: int):
        if self._state != "downloading":
            return
        self._frac = max(0.0, min(1.0, (got / total) if total else 0.0))
        self._draw_bar()
        if total:
            self.lbl_pct.configure(text="%d%%" % int(self._frac * 100))
            self.lbl_detail.configure(
                text="%.1f / %.1f MB" % (got / 1048576.0, total / 1048576.0))
        else:
            self.lbl_pct.configure(text="")
            self.lbl_detail.configure(text="已下载 %.1f MB" % (got / 1048576.0))

    def set_done(self):
        self._state = "done"
        self._frac = 1.0
        self._draw_bar()
        self._draw_head()
        self.lbl_sub.configure(text="下载完成，正在覆盖安装并重启…")
        self.lbl_pct.configure(text="100%", fg=P["ok"])
        self.btn_cancel.set_text("正在重启…")

    def close(self):
        try:
            self.top.destroy()
        except tk.TclError:
            pass

    def _draw_bar(self):
        try:
            w = self.bar.winfo_width()
        except tk.TclError:
            return
        if w <= 4:
            return
        self.bar.delete("all")
        h = self.BAR_H
        r = h / 2.0
        _round_rect(self.bar, 0, 0, w, h, r, fill=P["inp"])
        if self._frac <= 0:
            return
        color = P["ok"] if self._state == "done" else P["acc"]
        fw = min(w, max(h, int(w * self._frac)))
        # 极简黑白：纯色实心进度条，不加蓝色高光
        _round_rect(self.bar, 0, 0, fw, h, r, fill=color)


class _ConfigUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title(APP_NAME + " · 校园网自动连接")
        root.configure(bg=P["bg"])
        # Tk 8.6 的 geometry 按 96dpi 单位换算，DPI 感知进程在高分屏下窗口会缩小：
        # 用 tk scaling 反向补偿（缩放比例 = scaling × 0.75）
        self._scale = float(root.tk.call("tk", "scaling"))
        # 窗口尺寸记忆：优先用上次用户拖拽的尺寸，超屏/过小时回退默认
        self._user_w = self._user_h = None
        self._auto_w = self._auto_h = 0
        self._normal_rect = None      # 最大化前的普通窗口矩形 (x, y, w, h)
        self._maximized_flag = False
        self._drag = None             # 标题栏拖动状态
        self._snap_prev = None        # 贴边分屏的预览浮层
        self._snap_zone = None
        self._grips = []              # 无边框窗口的边缘/角落缩放手柄
        self._tb_ctl = None           # 右上角窗口控制按钮画布
        self._tb_hover = None
        saved_w, saved_h, saved_x, saved_y = _load_win_state()
        zf = self._scale * 0.75
        self._frame_fx, self._frame_fy = _frame_extents()
        min_w = int(480 * zf)
        min_h = int(410 * zf)
        self._min_w, self._min_h = min_w, min_h
        if (min_w <= saved_w <= root.winfo_screenwidth()
                and min_h <= saved_h <= root.winfo_screenheight()):
            w, h = saved_w, saved_h
        else:
            w, h = int(560 * zf), int(440 * zf)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        # 位置记忆：与当前屏幕有可见交叠才恢复，否则居中偏上（QQ/微信登录窗习惯；防显示器变化后窗口跑到屏幕外）
        if (saved_x is not None and saved_y is not None
                and saved_x < sw - 80 and saved_y < sh - 60
                and saved_x + w > 80 and saved_y + h > 60):
            x, y = int(saved_x), int(saved_y)
        else:
            x, y = max(0, (sw - w) // 2), max(0, (sh - h) // 3)
        self._auto_w, self._auto_h = w, h
        root.geometry("%dx%d" % (w, h))
        # 窗口尚未映射：此时 Tk 的最小尺寸会被系统边框额外放大，先减掉边框；映射前用原生接口定好外框
        root.minsize(max(1, min_w - self._frame_fx), max(1, min_h - self._frame_fy))
        root.resizable(True, True)
        root.protocol("WM_DELETE_WINDOW", self._on_close)
        root.bind("<Configure>", self._on_resize)
        _set_titlebar_dark(root, _THEME == "dark")

        self.status_var = tk.StringVar(value="")
        self._build()
        self._build_window_controls()
        # 标题栏拖动 / 双击最大化 / 四边缩放：按下时交给 Windows 原生移动/缩放循环（同 Electron / VS Code 无边框窗口），
        # 不再在 Tk 的 <B1-Motion> 里逐帧改 geometry 重排整窗，拖动丝滑不掉帧并自带 Aero Snap
        self._create_title_drag()
        self._create_resize_grips()
        # 先算完布局，再把原生标题栏裁掉：此时窗口尚未映射（withdraw 状态），
        # 设好精确外框后映射出来就是自绘标题栏，不会闪系统灰条，也不会被 Tk 多加一圈边框
        self.root.update_idletasks()
        _install_custom_frame(self.root)
        self._set_outer_rect(x, y, w, h)
        self.root.update_idletasks()
        self._sync_frame_state()
        self.root.after(50, lambda: _apply_round_corner(self.root))
        # DWM 圆角/描边配色：窗口映射前 wm_frame 句柄尚未定型，映射后再补两次
        self.root.after(80, self._refresh_titlebar)
        self.root.after(280, self._refresh_titlebar)

    def _refresh_titlebar(self):
        try:
            if self.root.winfo_exists():
                _set_titlebar_dark(self.root, _THEME == "dark")
        except tk.TclError:
            pass

    def _set_outer_rect(self, x, y, w, h):
        """用原生 SetWindowPos 设置精确外框（Tk 的 geometry 会把系统边框叠加上去）"""
        try:
            hwnd = _frame_hwnd(self.root)
            if hwnd:
                ctypes.windll.user32.SetWindowPos(
                    hwnd, 0, int(x), int(y), int(w), int(h), 0x0004 | 0x0010 | 0x0020)
        except Exception:
            pass

    def _live_rect(self, x, y, w, h):
        """拖动 / 缩放过程中的实时定位：宽度减掉 Tk 多算的系统边框，外框即所见尺寸"""
        self._auto_w, self._auto_h = w, h
        # 接近整屏高度时 Tk 的 geometry 会把系统边框叠成 +26px，改用原生接口精确设置
        if int(h) > self.root.winfo_screenheight() - 100:
            self._apply_rect(x, y, w, h)
            return
        self.root.geometry("%dx%d+%d+%d" % (max(1, int(w - self._frame_fx)), int(h), int(x), int(y)))

    def _apply_rect(self, x, y, w, h):
        """精确设置窗口外框（贴边分屏 / 最大化还原用）：先让 Tk 移好位置，再用原生接口校正宽高"""
        self._auto_w, self._auto_h = w, h
        try:
            self.root.geometry("+%d+%d" % (int(x), int(y)))
            self.root.update()
            self._set_outer_rect(x, y, w, h)
            self.root.update_idletasks()
        except tk.TclError:
            pass

    def _is_maximized(self):
        try:
            return self.root.state() == "zoomed"
        except tk.TclError:
            return False

    def _sync_frame_state(self, *_):
        """最大化/还原状态变化时：刷新右上角按钮图标、隐藏/恢复边缘缩放手柄"""
        try:
            maxed = self._is_maximized()
        except tk.TclError:
            return
        if maxed != self._maximized_flag:
            self._maximized_flag = maxed
            self._tb_draw()
            self._set_grips(not maxed)

    def _parse_geometry(self, spec=None):
        """当前窗口真实外框 (x, y, w, h)"""
        return _frame_rect(self.root)

    def _toggle_max(self, *_):
        """最大化 / 还原（系统原生最大化：任务栏、动画、圆角、阴影照常）"""
        if self._is_maximized():
            rect = self._normal_rect or self._parse_geometry()
            self.root.state("normal")
            self.root.update_idletasks()
            if rect:
                x, y, w, h = rect
                self._apply_rect(x, y, w, h)
                self._normal_rect = None
        else:
            cur = self._parse_geometry()
            if cur:
                self._normal_rect = cur
            self.root.state("zoomed")
        self.root.after(20, self._sync_frame_state)

    # ---- 右上角自绘窗口控制按钮（最小化 / 最大化·还原 / 关闭） ----
    def _build_window_controls(self):
        c = tk.Canvas(self.root, width=_TB_BTN_W * 3, height=_TB_H, bg=P["bg"],
                      highlightthickness=0, bd=0)
        c.place(relx=1.0, x=-_TB_BTN_W * 3, y=0, width=_TB_BTN_W * 3, height=_TB_H)
        c.tk.call("raise", c._w)   # Canvas.lift 是抬画布元素，这里要抬控件本身
        self._tb_ctl = c
        c.bind("<Motion>", self._tb_motion)
        c.bind("<Leave>", self._tb_leave)
        c.bind("<ButtonRelease-1>", self._tb_click)
        self._tb_draw()

    def _tb_draw(self):
        c = self._tb_ctl
        if c is None:
            return
        try:
            c.delete("all")
        except tk.TclError:
            return
        bw, bh = _TB_BTN_W, _TB_H
        cy = bh // 2
        hov = self._tb_hover
        if hov in (0, 1):
            c.create_rectangle(hov * bw, 0, (hov + 1) * bw, bh, fill=P["btn_f"], outline="")
        elif hov == 2:
            c.create_rectangle(2 * bw, 0, 3 * bw, bh, fill="#E81123", outline="")
        fg = P["txt"]
        # 最小化：短横线
        cx = bw // 2
        c.create_line(cx - 5, cy, cx + 5, cy, fill=fg, width=1)
        # 最大化 / 还原：方框 / 叠放两框
        cx = bw + bw // 2
        if self._maximized_flag:
            c.create_rectangle(cx - 6, cy - 3, cx + 2, cy + 5, outline=fg, width=1)
            c.create_line(cx - 4, cy - 5, cx + 4, cy - 5, fill=fg, width=1)
            c.create_line(cx + 4, cy - 5, cx + 4, cy + 3, fill=fg, width=1)
        else:
            c.create_rectangle(cx - 5, cy - 5, cx + 5, cy + 5, outline=fg, width=1)
        # 关闭：叉号（悬停红底白字，与 Windows 一致）
        cx = 2 * bw + bw // 2
        ccol = "#FFFFFF" if hov == 2 else fg
        c.create_line(cx - 5, cy - 5, cx + 5, cy + 5, fill=ccol, width=1)
        c.create_line(cx + 5, cy - 5, cx - 5, cy + 5, fill=ccol, width=1)

    def _tb_index(self, ev):
        try:
            i = int(ev.x // _TB_BTN_W)
        except Exception:
            return None
        return i if 0 <= i < 3 else None

    def _tb_motion(self, ev):
        i = self._tb_index(ev)
        if i != self._tb_hover:
            self._tb_hover = i
            self._tb_draw()

    def _tb_leave(self, _ev=None):
        if self._tb_hover is not None:
            self._tb_hover = None
            self._tb_draw()

    def _tb_click(self, ev):
        i = self._tb_index(ev)
        if i == 0:
            self.root.iconify()
        elif i == 1:
            self._toggle_max()
        elif i == 2:
            self._on_close()

    # ---- 标题栏拖动 / 双击最大化 / 贴边分屏 ----
    def _create_title_drag(self):
        """拖动区：左侧栏顶部（D 图标 + 登录器）和右侧 hero 整块；
        窗口控制按钮是独立画布、状态胶囊是子画布，各自接自己的点击，不受影响"""
        for w in (self.side_glow, self.hero):
            w.configure(cursor="arrow")
            w.bind("<ButtonPress-1>", self._title_press)
            w.bind("<Double-Button-1>", self._title_double)

    def _title_press(self, _ev):
        # 按下即进入 Windows 原生移动循环：鼠标移动/贴边/Aero Snap 全部由系统合成，
        # Tk 不再收到逐帧 <B1-Motion>，也就不存在 geometry 重排掉帧
        self._drag = None
        self._snap_zone = None
        _native_frame_loop(self.root, _HTCAPTION)

    def _title_motion(self, ev):
        d = self._drag
        if not d:
            return
        if not d["moved"]:
            if abs(ev.x_root - d["sx"]) < 3 and abs(ev.y_root - d["sy"]) < 3:
                return
            d["moved"] = True
        if d["from_max"]:
            # 最大化状态下拖动：先还原成普通尺寸，光标按横向比例落在标题栏上（与 Windows 一致）
            work = _work_rect_for_point(ev.x_root, ev.y_root)
            nw = self._user_w or int(560 * self._scale * 0.75)
            nh = self._user_h or int(440 * self._scale * 0.75)
            if self._normal_rect:
                nw, nh = self._normal_rect[2], self._normal_rect[3]
            frac = 0.5
            if work:
                ww = work[2] - work[0]
                if ww > 0:
                    frac = min(1.0, max(0.0, (ev.x_root - work[0]) / ww))
            nx = ev.x_root - int(nw * frac)
            ny = max(work[1] if work else 0, ev.y_root - _TB_H // 2)
            self.root.state("normal")
            self._apply_rect(nx, ny, nw, nh)
            d["from_max"] = False
            d["wx"], d["wy"], d["ww"], d["wh"] = nx, ny, nw, nh
            d["offx"], d["offy"] = ev.x_root - nx, ev.y_root - ny
            self.root.after(20, self._sync_frame_state)
        nx = ev.x_root - d["offx"]
        ny = ev.y_root - d["offy"]
        self._live_rect(nx, ny, d["ww"], d["wh"])
        self._update_snap_preview(ev.x_root, ev.y_root)

    def _title_release(self, ev):
        d = self._drag
        self._drag = None
        zone = self._snap_zone
        self._hide_snap_preview()
        if not d or not d["moved"] or not zone:
            return
        work = _work_rect_for_point(ev.x_root, ev.y_root)
        if not work:
            return
        cur = self._parse_geometry()
        if cur and not self._is_maximized():
            self._normal_rect = cur
        x0, y0, x1, y1 = work
        ww, wh = x1 - x0, y1 - y0
        if zone == "max":
            self.root.state("zoomed")
        elif zone == "left":
            self._apply_rect(x0, y0, ww // 2, wh)
            self._user_w, self._user_h = ww // 2, wh
        elif zone == "right":
            rw = ww - ww // 2
            self._apply_rect(x0 + ww // 2, y0, rw, wh)
            self._user_w, self._user_h = rw, wh
        self.root.after(20, self._sync_frame_state)

    def _title_double(self, _ev):
        self._drag = None
        self._hide_snap_preview()
        self._toggle_max()

    def _ensure_snap_preview(self):
        if self._snap_prev is not None:
            return self._snap_prev
        try:
            w = tk.Toplevel(self.root)
            w.withdraw()
            w.overrideredirect(True)
            w.attributes("-topmost", True)
            w.attributes("-alpha", 0.28)
            w.configure(bg="#FFFFFF" if _THEME == "dark" else "#111111")
            self._snap_prev = w
        except tk.TclError:
            self._snap_prev = None
        return self._snap_prev

    def _update_snap_preview(self, px, py):
        """拖到屏幕顶部 / 左右边缘时显示半透明落点预览"""
        work = _work_rect_for_point(px, py)
        if not work:
            return
        x0, y0, x1, y1 = work
        ww, wh = x1 - x0, y1 - y0
        zone, rect = None, None
        if py <= y0 + 3:
            zone, rect = "max", (x0, y0, ww, wh)
        elif px <= x0 + 3:
            zone, rect = "left", (x0, y0, ww // 2, wh)
        elif px >= x1 - 4:
            zone, rect = "right", (x0 + ww // 2, y0, ww - ww // 2, wh)
        if zone is None:
            self._hide_snap_preview()
            return
        self._snap_zone = zone
        prev = self._ensure_snap_preview()
        if prev is None:
            return
        try:
            prev.geometry("%dx%d+%d+%d" % rect)
            prev.deiconify()
            prev.lift()
        except tk.TclError:
            pass

    def _hide_snap_preview(self):
        self._snap_zone = None
        if self._snap_prev is not None:
            try:
                self._snap_prev.withdraw()
            except tk.TclError:
                pass

    # ---- 无边框后的边缘 / 角落缩放（隐形手柄，底色与所在区域一致） ----
    def _create_resize_grips(self):
        S = 132   # 侧栏宽度
        g = 5     # 边宽
        c = 9     # 角宽
        B3 = _TB_BTN_W * 3
        specs = [
            ("tl", dict(x=0, y=0, width=c, height=c), "size_nw_se", P["side"]),
            ("top_side", dict(x=c, y=0, width=S - c, height=g), "size_ns", P["side"]),
            ("top_content", dict(x=S, y=0, relwidth=1.0, width=-(S + B3 + c), height=g), "size_ns", P["bg"]),
            ("left", dict(x=0, y=c, width=g, relheight=1.0, height=-2 * c), "size_we", P["side"]),
            ("right", dict(relx=1.0, x=-g, y=_TB_H, width=g, relheight=1.0, height=-(_TB_H + c)), "size_we", P["bg"]),
            ("bl", dict(x=0, rely=1.0, y=-c, width=c, height=c), "size_ne_sw", P["side"]),
            ("bottom_side", dict(x=c, rely=1.0, y=-g, width=S - c, height=g), "size_ns", P["side"]),
            ("bottom_content", dict(x=S, rely=1.0, y=-g, relwidth=1.0, width=-(S + c), height=g), "size_ns", P["bg"]),
            ("br", dict(relx=1.0, x=-c, rely=1.0, y=-c, width=c, height=c), "size_nw_se", P["bg"]),
        ]
        for name, kw, cursor, bg in specs:
            f = tk.Frame(self.root, bg=bg, highlightthickness=0, bd=0, cursor=cursor)
            f._grip_name = name
            f._grip_kw = kw
            f.bind("<ButtonPress-1>", self._grip_press)
            self._grips.append(f)
        self._set_grips(not self._is_maximized())

    def _set_grips(self, visible):
        for f in self._grips:
            try:
                if visible:
                    f.place(**f._grip_kw)
                    f.lift()
                else:
                    f.place_forget()
            except tk.TclError:
                pass

    def _grip_press(self, ev):
        if self._is_maximized():
            return
        hit = {
            "tl": _HTTOPLEFT, "top_side": _HTTOP, "top_content": _HTTOP,
            "left": _HTLEFT, "right": _HTRIGHT,
            "bl": _HTBOTTOMLEFT, "bottom_side": _HTBOTTOM, "bottom_content": _HTBOTTOM,
            "br": _HTBOTTOMRIGHT,
        }.get(getattr(ev.widget, "_grip_name", ""))
        if not hit:
            return
        self._grip = None
        _native_frame_loop(self.root, hit)

    def _grip_motion(self, ev):
        d = getattr(self, "_grip", None)
        if not d:
            return
        name = d["name"]
        dx = ev.x_root - d["sx"]
        dy = ev.y_root - d["sy"]
        x, y, w, h = d["x"], d["y"], d["w"], d["h"]
        if name in ("br", "right"):
            w = d["w"] + dx
        if name in ("bl", "bottom_side", "bottom_content", "br"):
            h = d["h"] + dy
        if name in ("tl", "bl", "left"):
            w = d["w"] - dx
            if w < d["minw"]:
                w = d["minw"]
                x = d["x"] + (d["w"] - w)
            else:
                x = d["x"] + dx
        if name in ("tl", "top_side", "top_content"):
            h = d["h"] - dy
            if h < d["minh"]:
                h = d["minh"]
                y = d["y"] + (d["h"] - h)
            else:
                y = d["y"] + dy
        w = max(w, d["minw"])
        h = max(h, d["minh"])
        # 接近整屏高度时 Tk 的 geometry 会按系统边框多算 26px，改用原生接口精确设置
        if h > self.root.winfo_screenheight() - 100:
            self._apply_rect(x, y, w, h)
        else:
            self._live_rect(x, y, w, h)

    def _grip_release(self, _ev):
        if getattr(self, "_grip", None):
            self._grip = None
            if not self._is_maximized():
                _, _, gw, gh = _frame_rect(self.root)
                self._user_w, self._user_h = gw, gh

    def _draw_hero(self, *_):
        """内容区顶部标题栏（极简黑白：纯色底，无渐变光晕；上方 36px 是自绘标题栏拖动区）"""
        try:
            w = self.hero.winfo_width()
        except tk.TclError:
            return
        if w <= 4:
            return
        self.hero.delete("hero")
        h = 80
        self.hero.create_line(0, h - 1, w, h - 1, fill=P["line"], tags="hero")
        self.hero.create_text(22, h - 22, text=self._page_title, anchor="w", fill=P["txt"],
                              font=(FONT, 13, "bold"), tags="hero")

    def _draw_side_glow(self, *_):
        """侧栏顶部：自绘标题栏左段，只放 D 图标和「登录器」"""
        cv = self.side_glow
        try:
            cv.delete("all")
        except tk.TclError:
            return
        cy = _TB_H // 2
        s = 22
        x0, y0 = 14, cy - s // 2
        _round_rect(cv, x0, y0, x0 + s, y0 + s, 6, fill="#4A4A4A")
        _round_rect(cv, x0 + 1, y0 + 1, x0 + s - 1, y0 + s - 1, 5, fill="#111111")
        cv.create_text(x0 + s / 2, cy, text="D", fill="#FFFFFF", font=(FONT, 9, "bold"))
        cv.create_text(44, cy, text=APP_NAME, anchor="w", fill=P["txt"],
                       font=(FONT, 9, "bold"))

    def _geom(self, w, h):
        self._geom_abs(int(w * self._scale * 0.75), int(h * self._scale * 0.75))

    def _geom_abs(self, w, h):
        x, y, _, _ = _frame_rect(self.root)
        self._live_rect(x, y, w, h)

    def _on_resize(self, ev):
        """窗口尺寸变化：只有用户手动拖拽的才记为偏好（程序自动调整 / 最大化不算）"""
        if ev.widget is not self.root:
            return
        self._sync_frame_state()
        if self._is_maximized():
            return
        if (ev.width, ev.height) != (self._auto_w, self._auto_h):
            self._user_w, self._user_h = ev.width, ev.height

    def _on_close(self):
        """关闭前保存窗口尺寸与位置（最大化时保存的是还原后的普通窗口矩形）"""
        self._close_update_dialog()
        try:
            if getattr(self, "_poll_job", None):
                self.root.after_cancel(self._poll_job)
        except Exception:
            pass
        if self._is_maximized() and self._normal_rect:
            x, y, w, h = self._normal_rect
        else:
            x, y, w, h = _frame_rect(self.root)
        try:
            if w > 1 and h > 1:
                os.makedirs(_DATA_DIR, exist_ok=True)
                with open(_WIN_STATE, "w", encoding="utf-8") as f:
                    json.dump({"w": w, "h": h, "x": x, "y": y}, f)
        except OSError:
            pass
        self.root.destroy()

    def _label(self, parent, text):
        return tk.Label(parent, text=text, bg=P["bg"], fg=P["muted"],
                        font=(FONT, 9), anchor="w")

    def _entry(self, parent, show=None, ph=None):
        # 平时无边框，聚焦时显示亮色描边；ph 为灰色占位提示（QQ 登录框风格）
        e = tk.Entry(parent, relief="flat", bg=P["inp"], fg=P["txt"],
                     insertbackground=P["txt"], font=(FONT, 10),
                     highlightthickness=0, highlightbackground=P["acc"],
                     highlightcolor=P["acc"], show=show or "")
        e.bind("<FocusIn>", lambda _e: (e.configure(bg=P["inp_f"], highlightthickness=1)))
        e.bind("<FocusOut>", lambda _e: (e.configure(bg=P["inp"], highlightthickness=0)))
        e._ph, e._ph_on = ph, False
        e._ph_show = show or ""   # 密码框真实输入时的遮蔽符；占位提示不受遮蔽
        if ph:
            if e._ph_show:
                e.configure(show="")  # 占位态先显示灰字，输入时才变圆点
            e.insert(0, ph)
            e._ph_on = True
            e.configure(fg=P["dim"])
            e.bind("<FocusIn>", lambda _e: self._ph_clear(e), add="+")
            e.bind("<FocusOut>", lambda _e: self._ph_restore(e), add="+")
        return e

    def _ph_clear(self, e):
        if e._ph_on:
            e.delete(0, "end")
            e.configure(fg=P["txt"])
            if getattr(e, "_ph_show", ""):
                e.configure(show=e._ph_show)  # 进入真实输入态：密码框恢复圆点遮蔽
            e._ph_on = False

    def _ph_restore(self, e):
        if not e.get().strip():
            if getattr(e, "_ph_show", ""):
                e.configure(show="")  # 空内容时退为占位灰字
            e.insert(0, e._ph)
            e._ph_on = True
            e.configure(fg=P["dim"])

    def _build(self):
        """Wallpaper 现代风格：左侧导航栏 + 右侧内容区"""
        # ---- 左侧导航栏 ----
        side = tk.Frame(self.root, bg=P["side"], width=132)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        # 侧栏（#0F0F0F）与内容区（#000000）靠底色差自然分层，不加分隔线（同豆包）
        # 顶部画布（占位，不绘制渐变光晕）
        self.side_glow = tk.Canvas(side, bg=P["side"], highlightthickness=0, bd=0)
        self.side_glow.place(x=0, y=0, relwidth=1.0, height=80)
        self.side_glow.bind("<Configure>", self._draw_side_glow)
        # 圆角矩形导航项（标题栏区域只放 D 图标和「登录器」，Logo 不重复出现）
        self._tabs = {}
        nav_top = tk.Frame(side, bg=P["side"])
        nav_top.pack(fill="x", padx=10, pady=(48, 0))
        self._tabs["over"] = _RNav(nav_top, "概览", lambda: self._switch_tab("over"))
        self._tabs["over"].pack(fill="x", pady=(0, 6))
        self._tabs["log"] = _RNav(nav_top, "日志", lambda: self._switch_tab("log"))
        self._tabs["log"].pack(fill="x")

        # ---- 右侧内容区 ----
        content = tk.Frame(self.root, bg=P["bg"])
        content.pack(side="left", fill="both", expand=True)

        # 顶部 hero：纯色标题栏 + 页面标题 + 状态胶囊
        self._page_title = "概览"
        self.hero = tk.Canvas(content, bg=P["bg"], highlightthickness=0, bd=0, height=80)
        self.hero.pack(fill="x")
        self.hero.bind("<Configure>", self._draw_hero)
        self.capsule = tk.Canvas(self.hero, width=76, height=26, bg=P["inp"],
                                 highlightthickness=0, bd=0, cursor="arrow")
        self.capsule.place(relx=1.0, x=-88, y=45)
        self.capsule.create_text(48, 13, text="检测中", fill=P["muted"],
                                 font=(FONT, 8, "bold"))

        # 面板容器
        self.page_over = tk.Frame(content, bg=P["bg"])
        self.page_log = tk.Frame(content, bg=P["bg"])
        self.page_over.pack(fill="both", expand=True)
        self._current = "over"
        self._apply_nav_style()

        # ---- 概览页：圆角数据卡片 ----
        self.cards = tk.Frame(self.page_over, bg=P["bg"])
        self.cards.pack(fill="x", padx=22, pady=(14, 0))
        for col in range(3):
            self.cards.columnconfigure(col, weight=1, uniform="cards")
        self.card_net_v = tk.StringVar(value="—")
        self.card_isp_v = tk.StringVar(value="—")
        self.card_state_v = tk.StringVar(value="—")
        _RoundedCard(self.cards, "当前网络", self.card_net_v).grid(row=0, column=0, sticky="ew", padx=(0, 4))
        _RoundedCard(self.cards, "运营商", self.card_isp_v).grid(row=0, column=1, sticky="ew", padx=(4, 4))
        _RoundedCard(self.cards, "登录状态", self.card_state_v).grid(row=0, column=2, sticky="ew", padx=(4, 0))

        # ---- 概览页：表单 ----
        body = tk.Frame(self.page_over, bg=P["bg"])
        body.pack(fill="both", expand=True, padx=22, pady=(6, 0))

        self._label(body, "账号").pack(anchor="w", pady=(10, 3))
        self.ent_user = self._entry(body, ph="学号")
        self.ent_user.pack(fill="x", ipady=7)

        self._label(body, "密码").pack(anchor="w", pady=(10, 3))
        pwd_row = tk.Frame(body, bg=P["bg"])
        pwd_row.pack(fill="x")
        self.ent_pwd = self._entry(pwd_row, show="•", ph="密码")
        self.ent_pwd.pack(side="left", fill="x", expand=True, ipady=7)
        # 密码可见性切换（QQ/微信登录标配）
        self.btn_eye = _RoundBtn(pwd_row, "显示", self._toggle_pwd,
                                 primary=False, width=58, height=34)
        self.btn_eye.pack(side="left", padx=(8, 0))

        # QQ/微信式回车链：账号框回车跳密码框，密码框回车直接保存并测试连接
        self.ent_user.bind("<Return>", lambda _e: self.ent_pwd.focus_set())
        self.ent_pwd.bind("<Return>", lambda _e: self._save_test())

        self._label(body, "运营商").pack(anchor="w", pady=(10, 3))
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure("Domain.TCombobox", fieldbackground=P["inp"], background=P["inp"],
                        foreground=P["txt"], arrowcolor=P["muted"], bordercolor=P["inp"],
                        lightcolor=P["inp"], darkcolor=P["inp"], insertcolor=P["txt"],
                        selectbackground=P["acc"], selectforeground=P["acc_fg"],
                        font=(FONT, 10))
        style.map("Domain.TCombobox",
                  fieldbackground=[("readonly", P["inp"])],
                  selectbackground=[("readonly", P["inp"])],
                  foreground=[("readonly", P["txt"])])
        self.root.option_add("*TCombobox*Listbox.background", P["inp"])
        self.root.option_add("*TCombobox*Listbox.foreground", P["txt"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", P["acc"])
        self.root.option_add("*TCombobox*Listbox.selectForeground", P["acc_fg"])
        self.root.option_add("*TCombobox*Listbox.font", (FONT, 10))
        self.cmb_domain = ttk.Combobox(body, values=("电信", "联通", "移动无线", "移动有线", "学生", "教师"),
                                      style="Domain.TCombobox", state="readonly")
        self.cmb_domain.pack(fill="x", ipady=5)
        self.cmb_domain.bind("<<ComboboxSelected>>", self._on_domain_pick)

        # 高级设置按钮
        self.btn_adv = tk.Button(
            body, text="高级设置 ▾", relief="flat", bg=P["btn"],
            activebackground=P["btn_f"], fg=P["btn_txt"], activeforeground=P["btn_txt"],
            font=(FONT, 9), cursor="hand2", command=self._toggle_adv, borderwidth=0,
            pady=5, padx=12)
        self.btn_adv.pack(anchor="w", pady=(12, 0))
        self._adv_visible = False
        self.adv_frame = tk.Frame(body, bg=P["bg"])

        # ---- 高级设置：两列网格 ----
        grid = tk.Frame(self.adv_frame, bg=P["bg"])
        grid.pack(fill="x", pady=(8, 0))
        grid.columnconfigure(0, weight=1, uniform="adv")
        grid.columnconfigure(1, weight=1, uniform="adv")

        self.ent_portal = self._grid_item(grid, "认证门户地址", 0, 0)
        self.ent_domain = self._grid_item(grid, "运营商后缀", 0, 1)
        # ac_id / type / client_type 是学校认证固定参数（默认 1），不需要用户填写，保留在配置里
        self.ent_check = self._grid_item(grid, "检查网址", 1, 0)

        # ---- 高级设置：详细诊断日志（按钮式开关，放在「检查网址」右侧空位） ----
        self.var_verbose = tk.BooleanVar(value=bool(cfg.get("verbose_log", False)))
        tk.Label(grid, text="详细诊断日志", bg=P["bg"], fg=P["muted"],
                 font=(FONT, 9)).grid(row=2, column=1, sticky="w", pady=(6, 3), padx=(0, 8))
        self.btn_verbose = tk.Button(
            grid, text="已关闭", relief="flat", bg=P["btn"],
            activebackground=P["btn_f"], fg=P["btn_txt"], activeforeground=P["btn_txt"],
            font=(FONT, 9), cursor="hand2", borderwidth=0, pady=6, command=self._toggle_verbose)
        self.btn_verbose.grid(row=3, column=1, sticky="ew", padx=(0, 8), ipady=0)
        self._refresh_verbose_btn()

        row3 = tk.Frame(self.adv_frame, bg=P["bg"])
        row3.pack(fill="x", pady=(10, 0))
        row3.columnconfigure(0, weight=1, uniform="adv2")
        row3.columnconfigure(1, weight=1, uniform="adv2")
        tk.Label(row3, text="网络偏好", bg=P["bg"], fg=P["muted"],
                 font=(FONT, 9)).grid(row=0, column=0, sticky="w", pady=(0, 3))
        self.cmb_prefer = ttk.Combobox(row3, values=("有线网络优先", "无线网络优先"),
                                      style="Domain.TCombobox", state="readonly")
        self.cmb_prefer.grid(row=1, column=0, sticky="ew", padx=(0, 6), ipady=3)
        self.btn_opt = tk.Button(
            row3, text="一键系统优化", relief="flat", bg=P["btn"],
            activebackground=P["btn_f"], fg=P["btn_txt"], activeforeground=P["btn_txt"],
            font=(FONT, 9), cursor="hand2", command=self._run_opt, borderwidth=0, pady=6)
        self.btn_opt.grid(row=1, column=1, sticky="ew", padx=(6, 0))

        # ---- 高级设置：卸载 ----
        self.btn_uninst = tk.Button(
            self.adv_frame, text="卸载本程序", relief="flat", bg=P["inp"],
            activebackground=P["inp_f"], fg=P["err"], activeforeground=P["err"],
            font=(FONT, 9), cursor="hand2", command=self._ask_uninstall, borderwidth=0, pady=6)
        self.btn_uninst.pack(fill="x", pady=(12, 0))

        # ---- 概览页：版本与更新检查 ----
        ver_row = tk.Frame(self.page_over, bg=P["bg"])
        ver_row.pack(fill="x", padx=22, pady=(10, 0))
        self.lbl_ver = tk.Label(ver_row, text="当前版本 v" + APP_VERSION,
                                bg=P["bg"], fg=P["dim"], font=(FONT, 8))
        self.lbl_ver.pack(side="left")
        self.btn_update = tk.Label(ver_row, text="检查更新", bg=P["bg"], fg=P["acc"],
                                   font=(FONT, 8), cursor="hand2")
        self.btn_update.pack(side="left", padx=(12, 0))
        self.btn_update.bind("<Button-1>", lambda _e: self._check_update())

        # ---- 概览页：底部按钮 ----
        btns = tk.Frame(self.page_over, bg=P["bg"])
        btns.pack(fill="x", padx=22, pady=(12, 16))
        self.lbl_status = tk.Label(btns, textvariable=self.status_var, bg=P["bg"],
                                   fg=P["muted"], font=(FONT, 8), anchor="w")
        self.lbl_status.pack(side="left", fill="x", expand=True)
        self.btn_save = _RoundBtn(btns, "保存", self._save, primary=True, width=96, height=34)
        self.btn_save.pack(side="right")
        self.btn_test = _RoundBtn(btns, "保存并测试连接", self._save_test, primary=False, width=150, height=34)
        self.btn_test.pack(side="right", padx=(0, 8))

        # ---- 日志页 ----
        # 底部按钮栏先打包并贴底：高 DPI 下日志文本框默认请求高度很大，若先打包日志区会把按钮挤到窗口外
        log_btns = tk.Frame(self.page_log, bg=P["bg"])
        log_btns.pack(side="bottom", fill="x", padx=22, pady=(12, 16))
        self.btn_refresh = _RoundBtn(log_btns, "刷新", self._load_log, primary=False, width=76, height=30)
        self.btn_refresh.pack(side="right")
        self.btn_clear = _RoundBtn(log_btns, "清除日志", self._clear_log, primary=False, width=86, height=30)
        self.btn_clear.pack(side="right", padx=(0, 8))
        log_area = tk.Frame(self.page_log, bg=P["bg"])
        log_area.pack(fill="both", expand=True, padx=22, pady=(14, 0))
        self.txt_log = tk.Text(log_area, bg=P["inp"], fg=P["txt"], font=("Consolas", 9),
                               relief="flat", wrap="none", state="disabled", height=8,
                               padx=10, pady=8, highlightthickness=0, insertbackground=P["txt"])
        sb = _GlassScrollbar(log_area, command=self.txt_log.yview)
        self.txt_log.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt_log.pack(side="left", fill="both", expand=True)

        self._load_values()
        self._q = queue.Queue()
        threading.Thread(target=self._bg_status, daemon=True).start()
        self._poll_job = self.root.after(1000, self._poll_status)
        self._silent_job = self.root.after(1800, self._silent_check_update)

    def _apply_nav_style(self):
        for name, nav in self._tabs.items():
            nav.set_active(name == self._current)

    def _switch_tab(self, name):
        if name == self._current:
            return
        self._current = name
        self._apply_nav_style()
        self._page_title = "概览" if name == "over" else "日志"
        self._draw_hero()
        if name == "log":
            if self._adv_visible:
                self._toggle_adv()
            self.page_over.pack_forget()
            self.page_log.pack(fill="both", expand=True)
            self._load_log()
        else:
            self.page_log.pack_forget()
            self.page_over.pack(fill="both", expand=True)

    def _load_log(self):
        lines = []
        try:
            with open(_LOG, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()[-5000:]  # 支持完整历史（数千行无压力）
        except OSError:
            lines = ["（还没有日志）\n"]
        self.txt_log.configure(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.insert("1.0", "".join(lines))
        self.txt_log.configure(state="disabled")
        self.txt_log.see("end")
        self._fit_log_window()

    def _clear_log(self):
        """清空日志（含自动轮转出的 .old 旧日志），并在新日志里留一条记录"""
        try:
            for p in (_LOG, _LOG + ".old"):
                if os.path.exists(p):
                    os.remove(p)
        except OSError as e:
            self.status_var.set("清除日志失败：%s" % e)
            return
        log("日志已清空")
        self._load_log()

    def _fit_log_window(self):
        """日志自适应：窗口只调大不调小；按最近日志行的真实像素宽调整，避免老日志超长行把窗口撑满屏"""
        try:
            text = self.txt_log.get("1.0", "end-1c")
        except Exception:
            return
        if not text.strip():
            return
        lines = text.splitlines()[-500:]  # 只看最近 500 行（历史开机自启路径等超长行不参与）
        f = tkfont.Font(family="Consolas", size=9)
        max_w = max((f.measure(l.rstrip("\n")) for l in lines), default=0)
        # 窗口宽 = 侧栏 132 + 内容区左右留白 44 + 滚动条 10 + 最长行真实像素宽 + 余量 30
        need_w = 132 + 44 + 10 + max_w + 30
        need_w = min(need_w, int(self.root.winfo_screenwidth() * 0.72))
        need_w = max(need_w, int(480 * self._scale * 0.75))
        # 高度：尽量多显示几行，但不超过屏幕 82%
        line_h = f.metrics("linespace")
        need_h = 200 + min(len(lines), 100) * line_h
        need_h = min(need_h, int(self.root.winfo_screenheight() * 0.82))
        need_h = max(need_h, int(410 * self._scale * 0.75))
        cur_w, cur_h = self.root.winfo_width(), self.root.winfo_height()
        if need_w > cur_w or need_h > cur_h:
            self._geom_abs(max(cur_w, need_w), max(cur_h, need_h))

    def _grid_item(self, parent, label, row, col):
        tk.Label(parent, text=label, bg=P["bg"], fg=P["muted"],
                 font=(FONT, 9)).grid(row=row * 2, column=col, sticky="w", pady=(6, 3),
                                      padx=(0, 8))
        e = self._entry(parent)
        e.grid(row=row * 2 + 1, column=col, sticky="ew", padx=(0, 8), ipady=4)
        return e

    def _bg_status(self):
        """后台线程持续检测网络状态，结果交给主线程刷新卡片与胶囊"""
        last = None
        while True:
            try:
                kind, ip = pick_link()
                online = is_online(source_ip=ip, ifindex=_ifindex_for_ip(ip)) if kind else False
                if (kind, ip, online) != last:
                    last = (kind, ip, online)
                    self._q.put((kind, ip, online))
            except Exception:
                pass
            time.sleep(5)

    def _poll_status(self):
        """主线程轮询队列，刷新状态 UI"""
        try:
            if not self.root.winfo_exists():
                return
        except tk.TclError:
            return
        while True:
            try:
                item = self._q.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, tuple) and len(item) == 2 and item[0] == "test":
                # 连接测试结果（后台线程回传）
                self.status_var.set(item[1])
                self._testing = False
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update":
                # 更新检查结果（后台线程回传）
                self._apply_update_result(item[1])
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update_silent":
                self._apply_silent_update_result(item[1])
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update_progress":
                dlg = getattr(self, "_update_dlg", None)
                if dlg is not None:
                    got, total = item[1]
                    dlg.set_progress(got, total)
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update_failed":
                self._updating = False
                self._close_update_dialog()
                self.btn_update.configure(text="更新失败，点击重试", fg=P["err"], cursor="hand2")
                self.btn_update.bind("<Button-1>", lambda _e: self._start_update())
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update_cancelled":
                self._updating = False
                self._close_update_dialog()
                self.btn_update.configure(text="立即更新", fg=P["ok"], cursor="hand2")
                self.btn_update.bind("<Button-1>", lambda _e: self._start_update())
            elif isinstance(item, tuple) and len(item) == 2 and item[0] == "update_ready":
                dlg = getattr(self, "_update_dlg", None)
                if dlg is not None:
                    dlg.set_done()
                self.lbl_ver.configure(text="更新已下载，正在安装…")
                self.btn_update.configure(text="正在重启…", fg=P["ok"], cursor="arrow")
                self.root.after(900, self._finish_update)
            else:
                kind, ip, online = item
                self._apply_status(kind, ip, online)
        try:
            self._poll_job = self.root.after(1000, self._poll_status)
        except tk.TclError:
            pass  # 窗口已销毁，停止轮询

    def _apply_status(self, kind, ip, online):
        self.card_net_v.set("%s %s" % (kind, ip) if kind else "未连接")
        self.card_isp_v.set(_DOMAIN_TO_CN.get(cfg.get("domain", ""), cfg.get("domain", "") or "—"))
        self.card_state_v.set("已认证" if online else ("未认证" if kind else "—"))
        self.capsule.delete("all")
        color = P["online"] if online else P["offline"]
        self.capsule.create_oval(8, 6, 18, 16, fill=color, outline="")
        self.capsule.create_oval(8, 6, 18, 16, fill="", outline=color, width=1)
        self.capsule.create_text(48, 13, text=("在线" if online else "离线"), fill=color,
                                 font=(FONT, 8, "bold"))

    def _on_domain_pick(self, _evt=None):
        """下拉选中文运营商后，同步把对应后缀填进高级设置里的后缀框"""
        cn = self.cmb_domain.get().strip()
        self.ent_domain.delete(0, "end")
        self.ent_domain.insert(0, _CN_TO_DOMAIN.get(cn, cn))

    def _toggle_adv(self):
        self._adv_visible = not self._adv_visible
        if self._adv_visible:
            self.adv_frame.pack(fill="x")
            self.btn_adv.configure(text="收起高级设置 ▴")
            # 展开时保证窗口足够高；宽度保持用户当前设置
            need_h = int(690 * self._scale * 0.75)
            if self.root.winfo_height() < need_h:
                self._geom_abs(self.root.winfo_width(), need_h)
            self.root.minsize(int(480 * self._scale * 0.75), need_h)
        else:
            self.adv_frame.pack_forget()
            self.btn_adv.configure(text="高级设置 ▾")
            self.root.minsize(int(480 * self._scale * 0.75), int(410 * self._scale * 0.75))

    def _toggle_pwd(self):
        """切换密码明文/密文显示"""
        if self.ent_pwd._ph_on:
            self._ph_clear(self.ent_pwd)  # 占位态先进入真实输入态
        if self.ent_pwd.cget("show") == "":
            self.ent_pwd.configure(show="•")
            self.btn_eye.set_text("显示")
        else:
            self.ent_pwd.configure(show="")
            self.btn_eye.set_text("隐藏")

    def _set_entry(self, e, val):
        """填充配置值；空值恢复灰色占位提示"""
        e._ph_on = False
        e.delete(0, "end")
        e.configure(fg=P["txt"])
        if getattr(e, "_ph_show", ""):
            e.configure(show=e._ph_show)  # 密码框填真实密码时恢复圆点遮蔽
        if val:
            e.insert(0, val)
        else:
            self._ph_restore(e)

    def _load_values(self):
        self._set_entry(self.ent_user, cfg.get("username", ""))
        self._set_entry(self.ent_pwd, cfg.get("password", ""))
        self.cmb_domain.set(_DOMAIN_TO_CN.get(cfg.get("domain", ""), cfg.get("domain", "")))
        for _e in (self.ent_domain, self.ent_portal, self.ent_check):
            _e.delete(0, "end")
        self.ent_domain.insert(0, cfg.get("domain", ""))
        self.ent_portal.insert(0, cfg.get("portal", ""))
        self.ent_check.insert(0, cfg.get("check_url", ""))
        self.cmb_prefer.set("无线网络优先" if cfg.get("prefer") == "wifi" else "有线网络优先")
        self.var_verbose.set(bool(cfg.get("verbose_log", False)))
        self._refresh_verbose_btn()
        self._refresh_sysopt_btn()

    def _refresh_sysopt_btn(self):
        """执行过系统优化后直接覆盖按钮文字，不再另加说明文本。"""
        self.btn_opt.configure(text=("已执行过系统优化" if sysopt_done() else "一键系统优化"))

    def _refresh_verbose_btn(self):
        """刷新详细诊断日志按钮：配色与「一键系统优化」完全一致，仅用文字区分状态。"""
        on = bool(self.var_verbose.get())
        self.btn_verbose.configure(
            text=("已开启" if on else "已关闭"), bg=P["btn"], activebackground=P["btn_f"],
            fg=P["btn_txt"], activeforeground=P["btn_txt"])

    def _toggle_verbose(self, _evt=None):
        """点击按钮切换并立即生效保存（无需再点底部保存）。"""
        global _VERBOSE
        on = not bool(self.var_verbose.get())
        self.var_verbose.set(on)
        cfg["verbose_log"] = on
        _VERBOSE = on
        save_config()
        self._refresh_verbose_btn()

    def _run_opt(self):
        if getattr(self, "_opting", False):
            return
        self._opting = True
        try:
            self.status_var.set("正在请求管理员权限，请在弹窗中确认")
            self.root.update_idletasks()
            if request_sysopt():
                self.status_var.set("已发出优化请求，完成后按钮状态自动更新")
                self._sysopt_poll_left = 45  # 最多跟踪 90 秒，完成后按钮文字变为「已执行过系统优化」
                self.root.after(2000, self._poll_sysopt_mark)
            else:
                self.status_var.set("请求失败，请以管理员身份运行后重试")
        finally:
            self._opting = False

    def _poll_sysopt_mark(self):
        if sysopt_done():
            self._refresh_sysopt_btn()
            self.status_var.set("系统优化已完成")
            return
        self._sysopt_poll_left = getattr(self, "_sysopt_poll_left", 0) - 1
        if self._sysopt_poll_left > 0:
            try:
                self.root.after(2000, self._poll_sysopt_mark)
            except tk.TclError:
                pass

    def _ask_uninstall(self):
        """弹出确认窗（跟随系统明暗与 DPI 缩放），确认后执行卸载"""
        top = tk.Toplevel(self.root)
        top.withdraw()
        top.title("卸载")
        top.configure(bg=P["bg"])
        top.transient(self.root)
        top.resizable(False, False)
        w = int(420 * self._scale * 0.75)
        top.protocol("WM_DELETE_WINDOW", top.destroy)

        tk.Label(top, text="卸载登录器？", bg=P["bg"], fg=P["txt"],
                 font=(FONT, 12, "bold")).pack(pady=(20, 8))
        tk.Label(top, text="将删除开机自动连接的计划任务、全部账号配置与日志，以及本程序文件（exe）。此操作不可恢复。",
                 bg=P["bg"], fg=P["muted"], font=(FONT, 9), justify="center",
                 wraplength=w - 56).pack(padx=28, pady=(0, 16))

        btns = tk.Frame(top, bg=P["bg"])
        btns.pack(pady=(0, 16))
        _RoundBtn(btns, "取消", top.destroy, primary=False, width=96, height=34).pack(side="left", padx=(0, 12))
        _RoundBtn(btns, "确认卸载", lambda: (top.destroy(), self._do_uninstall()),
                  danger=True, width=120, height=34).pack(side="left")

        # 右上角自绘关闭按钮（窗口无系统标题栏，与主窗口、更新窗一致）
        btn_close = _DialogClose(top, top.destroy, bg=P["bg"])
        btn_close.place(relx=1.0, x=-8, y=8, anchor="ne")
        # 顶部 44px 空白区可拖动（无边框弹窗与主窗口同一套原生移动循环）
        def _dlg_press(ev):
            if ev.widget is btn_close:
                return
            try:
                if ev.y_root - top.winfo_rooty() < 44:
                    _native_frame_loop(top, _HTCAPTION)
            except tk.TclError:
                pass
        top.bind("<ButtonPress-1>", _dlg_press, add="+")

        # 按实际内容高度定尺寸（高 DPI 下文字变大也不会被裁切）
        top.update_idletasks()
        h = top.winfo_reqheight()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - w) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - h) // 2
        top.geometry("%dx%d+%d+%d" % (w, h, max(x, 0), max(y, 0)))
        _activate_frameless(top, drag_h=44, resizable=False)
        _set_frameless_rect(top, max(x, 0), max(y, 0), w, h)
        top.deiconify()
        top.lift()
        try:
            top.grab_set()
        except tk.TclError:
            pass

        # 映射后再套标题栏配色 / 圆角（与主窗口、更新窗一致）
        def _style():
            try:
                if top.winfo_exists():
                    _set_titlebar_dark(top, _THEME == "dark")
                    _apply_round_corner(top)
            except tk.TclError:
                pass
        top.after(40, _style)
        top.after(40, lambda: _frameless_exclude_widget(top, btn_close))
        top.after(220, _style)
        top.after(240, lambda: _frameless_exclude_widget(top, btn_close))

    def _do_uninstall(self):
        """执行卸载：清计划任务 + 清数据 → 生成删除 exe 的批处理 → 退出"""
        done = uninstall_cleanup()
        log("卸载：已清理 %s" % ("、".join(done) if done else "无"))
        stage_uninstall()
        self.root.destroy()

    def _collect(self):
        # 占位提示状态视为空值
        def _val(e):
            return "" if e._ph_on else e.get().strip()
        # 运营商后缀优先取高级设置里的实际值（下拉只是快捷方式）
        dom = self.ent_domain.get().strip() or _CN_TO_DOMAIN.get(self.cmb_domain.get().strip(), "")
        # 认证参数是学校固定值，不暴露给用户，沿用已保存的或默认 1
        return {
            "username": _val(self.ent_user),
            "password": _val(self.ent_pwd),
            "domain": dom,
            "portal": self.ent_portal.get().strip(),
            "ac_id": cfg.get("ac_id", "1") or "1",
            "type": cfg.get("type", "1") or "1",
            "client_type": cfg.get("client_type", "1") or "1",
            "check_url": self.ent_check.get().strip() or CHECK_URL,
            "prefer": "wifi" if self.cmb_prefer.get().strip() == "无线网络优先" else "wired",
            "verbose_log": bool(self.var_verbose.get()),
        }

    def _silent_check_update(self):
        """打开软件后后台静默查一次更新：有新版直接把按钮变为「立即更新」，无新版/失败不打扰界面"""
        try:
            if not self.root.winfo_exists() or getattr(self, "_updating", False):
                return
        except Exception:
            return
        self._updating = True
        self._silent_updating = True
        threading.Thread(target=self._silent_update_bg, daemon=True).start()

    def _silent_update_bg(self):
        self._q.put(("update_silent", check_latest(GITHUB_OWNER, GITHUB_REPO)))

    def _apply_silent_update_result(self, info):
        if not getattr(self, "_silent_updating", False):
            return
        self._silent_updating = False
        self._updating = False
        try:
            self.btn_update.configure(text="检查更新", fg=P["txt"], cursor="hand2")
            self.btn_update.bind("<Button-1>", lambda _e: self._check_update())
            if info and _ver_tuple(info["tag"]) > _ver_tuple(APP_VERSION):
                new_ver = info["tag"].lstrip("v")
                asset = pick_update_asset(info)
                if asset and getattr(sys, "frozen", False):
                    self.lbl_ver.configure(text="当前版本 v%s → 新版 v%s" % (APP_VERSION, new_ver))
                    self._pending_update = info
                    self.btn_update.configure(text="立即更新", fg=P["ok"], cursor="hand2")
                    self.btn_update.bind("<Button-1>", lambda _e: self._start_update())
        except Exception:
            pass

    def _check_update(self):
        """手动检查更新：后台查 GitHub 最新 Release，不阻塞界面"""
        if getattr(self, "_updating", False):
            return
        self._updating = True
        self.btn_update.configure(text="检查中…", fg=P["muted"], cursor="arrow")
        threading.Thread(target=self._check_update_bg, daemon=True).start()

    def _check_update_bg(self):
        self._q.put(("update", check_latest(GITHUB_OWNER, GITHUB_REPO)))

    def _apply_update_result(self, info):
        self._updating = False
        self._pending_update = None
        self.lbl_ver.configure(text="当前版本 v" + APP_VERSION)
        if info is None:
            self.btn_update.configure(text="检查失败，点击重试", fg=P["err"], cursor="hand2")
            self.btn_update.bind("<Button-1>", lambda _e: self._check_update())
            return
        if _ver_tuple(info["tag"]) > _ver_tuple(APP_VERSION):
            new_ver = info["tag"].lstrip("v")
            self.lbl_ver.configure(text="当前版本 v%s → 新版 v%s" % (APP_VERSION, new_ver))
            asset = pick_update_asset(info)
            if asset and getattr(sys, "frozen", False):
                # 有 exe 安装包且在打包运行环境：一键下载并自动替换安装
                self._pending_update = info
                self.btn_update.configure(text="立即更新", fg=P["ok"], cursor="hand2")
                self.btn_update.bind("<Button-1>", lambda _e: self._start_update())
            elif info["url"]:
                # 无安装包资产或源码运行（无法自替换）：退回打开下载页
                self.btn_update.configure(text="下载 v" + new_ver, fg=P["ok"], cursor="hand2")
                self.btn_update.bind("<Button-1>", lambda _e: webbrowser.open(info["url"]))
            else:
                self.btn_update.bind("<Button-1>", lambda _e: self._check_update())
        else:
            self.lbl_ver.configure(text="当前版本 v%s（已是最新）" % APP_VERSION)
            self.btn_update.configure(text="已是最新版本", fg=P["dim"], cursor="arrow")
            self.btn_update.bind("<Button-1>", lambda _e: self._check_update())

    def _start_update(self):
        """一键自动更新：弹出进度窗 → 后台下载新版 exe → 生成替换脚本 → 退出并重启"""
        if getattr(self, "_updating", False) or not getattr(self, "_pending_update", None):
            return
        asset = pick_update_asset(self._pending_update)
        if not asset:
            self._check_update()
            return
        self._updating = True
        self._update_cancel = threading.Event()
        self.btn_update.configure(text="正在下载…", fg=P["acc"], cursor="arrow")
        self._open_update_dialog(self._pending_update["tag"].lstrip("v"))
        threading.Thread(target=self._download_update_bg, args=(asset,), daemon=True).start()

    def _open_update_dialog(self, new_ver):
        self._close_update_dialog()
        self._update_dlg = _UpdateDialog(self.root, new_ver, on_cancel=self._cancel_update)

    def _close_update_dialog(self):
        dlg = getattr(self, "_update_dlg", None)
        if dlg is not None:
            dlg.close()
            self._update_dlg = None

    def _cancel_update(self):
        """用户点「取消」或关进度窗：中止下载（不替换、不退出）"""
        ev = getattr(self, "_update_cancel", None)
        if ev is not None and getattr(self, "_updating", False) and not ev.is_set():
            ev.set()
            dlg = getattr(self, "_update_dlg", None)
            if dlg is not None:
                dlg.set_cancelling()

    def _finish_update(self):
        """下载就绪：关掉进度窗，退出主进程，由后台脚本覆盖 exe 并重启"""
        self._close_update_dialog()
        self._on_close()

    def _download_update_bg(self, asset):
        cur = os.path.abspath(sys.executable)
        dest = cur + ".new"
        try:
            # 可写性探测：exe 目录不可写（如 Program Files）时落到临时目录
            with open(dest, "wb"):
                pass
        except OSError:
            dest = os.path.join(tempfile.gettempdir(), "登录器_新版本.exe")
        last = [0.0]
        stat = {"got": 0, "total": 0}
        ev = getattr(self, "_update_cancel", None)

        def on_prog(got, total):
            stat["got"], stat["total"] = got, total
            now = time.time()
            if now - last[0] < 0.15 and (total == 0 or got < total):
                return
            last[0] = now
            self._q.put(("update_progress", (got, total)))

        if not download_update(asset["url"], dest, progress=on_prog, cancel=ev):
            self._q.put(("update_cancelled" if (ev is not None and ev.is_set())
                         else "update_failed", None))
            return
        self._q.put(("update_progress", (stat["got"] or 1, stat["total"] or stat["got"] or 1)))
        if stage_update(dest, cur):
            self._q.put(("update_ready", None))
        else:
            self._q.put(("update_failed", None))

    def _save(self) -> bool:
        global _VERBOSE
        data = self._collect()
        if not data["username"] or not data["password"]:
            self.status_var.set("请填写账号和密码")
            return False
        for k, v in data.items():
            cfg[k] = v
        cfg["portal"] = cfg["portal"].rstrip("/") or PORTAL
        _VERBOSE = bool(cfg.get("verbose_log", False))
        save_config()
        _save_secrets()
        self.status_var.set("已保存")
        return True

    def _save_test(self):
        if getattr(self, "_testing", False):
            return  # 连接测试进行中，忽略连点/重复回车
        if not self._save():
            return
        self._testing = True
        self.status_var.set("正在测试连接…")
        # 链路等待 + 登录验证最长可达 1-2 分钟，必须在后台线程跑，否则界面假死
        threading.Thread(target=self._run_test_bg, daemon=True).start()

    def _run_test_bg(self):
        try:
            self._q.put(("test", ensure_online(force=True)))
        except Exception as e:
            self._q.put(("test", "测试异常：%s" % e))


def _set_window_icon(root):
    """应用 D 图标：打包环境取 _MEIPASS，源码环境兼容 icon 子目录；用 default= 让后续 Toplevel 一并继承"""
    try:
        cands = []
        if getattr(sys, "frozen", False) and getattr(sys, "_MEIPASS", None):
            cands.append(os.path.join(sys._MEIPASS, "campus_icon.ico"))
        base = os.path.dirname(os.path.abspath(sys.argv[0] if getattr(sys, "frozen", False) else __file__))
        cands.append(os.path.join(base, "campus_icon.ico"))
        cands.append(os.path.join(base, "icon", "campus_icon.ico"))
        for ico in cands:
            if os.path.exists(ico):
                try:
                    root.iconbitmap(default=ico)
                except Exception:
                    root.iconbitmap(ico)
                break
    except Exception:
        pass


def run_config_gui():
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()          # 先隐藏：装好布局和自绘标题栏后再显示，避免闪出系统标题栏
    _set_window_icon(root)
    _ConfigUI(root)
    root.deiconify()
    root.mainloop()


_HEADLESS_MUTEX = None


def _acquire_headless_mutex() -> bool:
    """静默检测进程单实例互斥：多个触发源（联网事件 / 睡眠唤醒 / 双击）同时命中时只跑一份，避免重复登录与日志重复。"""
    global _HEADLESS_MUTEX
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        h = k32.CreateMutexW(None, False, "Local\\CampusLoginHeadlessRun")
        err = ctypes.get_last_error()
        if not h:
            # CreateMutexW 返回 NULL：err==5(ERROR_ACCESS_DENIED) 表示互斥体由更高权限/他人持有，
            # 视为已有检测在跑应退出；其它创建失败（如资源不足）才放行继续，避免阻塞正常登录。
            return False if err == 5 else True
        if err == 183:  # ERROR_ALREADY_EXISTS：已有实例在跑
            try:
                k32.CloseHandle(h)
            except Exception:
                pass
            return False
        _HEADLESS_MUTEX = h
        return True
    except Exception:
        return True


def main():
    t_main = time.time()
    load_config()
    args = sys.argv[1:]
    headless = "--headless" in args
    try:
        vlog("程序启动：版本 v%s，模式=%s，参数=%s，管理员=%s，进程创建至今 %s（含解包/启动）"
             % (APP_VERSION, "后台静默" if headless else "图形界面",
                (" ".join(args) if args else "无"), "是" if _is_admin() else "否",
                _dur(_process_age())))
    except Exception:
        pass

    if "--register-task" in args:
        # 提权后重新进入：注册最高权限任务后退出（解锁「自动开 WiFi」）
        try:
            ok, msg = autostart_set(True)
            log("以管理员权限注册开机自动连接任务：%s（%s）" % ("成功" if ok else "失败", msg))
        except Exception as e:
            log("以管理员权限注册任务异常：%s" % e)
        return

    if "--sysopt" in args:
        try:
            result = run_sysopt()
            log("系统优化完成：%s" % result)
        except Exception as e:
            log("系统优化异常：%s" % e)
        return

    missing = not cfg["username"].strip() or not cfg["password"].strip()

    # 1) 打开配置窗口的两条路径（--config 或尚未配置账号）
    if "--config" in args or missing:
        if headless:
            if missing:
                try:
                    os.makedirs(_DATA_DIR, exist_ok=True)
                    if not os.path.exists(_CONFIG):
                        save_config()
                except OSError:
                    pass
                if _secrets_failed:
                    log("密码库解密未就绪（DPAPI 凭据加载中），本次跳过，稍后自动重试")
                else:
                    log("未配置账号密码：双击本程序打开配置窗口，或运行 --config")
            return
        # GUI 路径：后台注册/升级任务（非管理员且权限不足时弹一次 UAC），不阻塞界面
        threading.Thread(target=_ensure_autostart_interactive, daemon=True).start()
        run_config_gui()
        return

    # 静默检测互斥：联网事件 / 断网事件 / 睡眠唤醒 / 双击可能同时触发，避免多个实例并发重复登录、重复开关 WiFi
    if headless and not _is_admin():
        # 普通权限后台调用：优先读本地首次核验标记（0 次查询）直接转交最高权限任务，避免普通权限抢锁空跑
        try:
            stamp = _read_task_stamp()
            if stamp is not None and stamp.get("high"):
                r = _run_hidden(["schtasks", "/run", "/tn", _AUTOSTART_TASK], timeout=10)
                if r.returncode == 0:
                    log("非管理员后台调用，已转交最高权限计划任务执行检测")
                    vlog("后台转交计划任务耗时：进程创建至今 %s" % _dur(_process_age()))
                    return
                _clear_task_stamp()  # 标记失效（任务被外部删了）：清理后下次重新核验
            elif stamp is None and autostart_is_high():
                r = _run_hidden(["schtasks", "/run", "/tn", _AUTOSTART_TASK], timeout=10)
                if r.returncode == 0:
                    log("非管理员后台调用，已转交最高权限计划任务执行检测")
                    vlog("后台转交计划任务耗时：进程创建至今 %s" % _dur(_process_age()))
                    return
        except Exception:
            pass

    if headless and not _acquire_headless_mutex():
        return

    # 2) 双击启动（已配置凭据、非 headless）且非管理员：
    #    优先直接触发已注册的最高权限计划任务完成检测（免提权）；任务不可用时才弹一次 UAC，
    #    由最高权限的 --headless 子进程完成检测与 WiFi 开关（改无线电需要管理员权限）
    if (not headless) and (not _is_admin()):
        if _run_autostart_task():
            log("已通过计划任务在后台执行检测（无需重复提权）")
            return
        if _elevate_headless():
            log("已请求管理员权限执行检测（请在 UAC 弹窗点「是」）")
            return
        # 用户拒绝 UAC：降级为普通权限继续（只能断开/连接已开启的 WiFi，无法开关 WiFi 开关）

    # 3) 静默检测主流程
    at = None
    if headless:
        # 仅首次启动（无本地核验标记）时后台自检一次任务；标记有效时完全不做任务查询、不等线程
        if _read_task_stamp() is None:
            at = threading.Thread(target=ensure_autostart, daemon=True)
            at.start()
    else:
        # 正常权限的交互启动：内部有本地标记会直接秒退
        threading.Thread(target=_ensure_autostart_interactive, daemon=True).start()

    result = ensure_online(wait_mutex=(0.0 if headless else 30.0))
    tlog("主流程已返回结果（程序启动至今 %s）：%s" % (_dur(_process_age()), result))
    if headless:
        # 后台自动连接（计划任务触发）：重要结果弹系统通知，其余保持静默
        if result.startswith("登录成功"):
            notify("校园网自动连接", result)
        elif result.startswith("多次登录未成功"):
            notify("校园网自动连接失败", result, kind="error")
        if at is not None:
            try:
                at.join(timeout=6)  # 仅首次自检时等待任务注册收尾（正常 <1 秒）
            except Exception:
                pass


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as e:
        log("运行异常：%s" % e)
