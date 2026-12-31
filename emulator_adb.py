# -*- coding: utf-8 -*-
"""
emulator_adb.py -- 按「模拟器进程 PID」解析并执行 ADB 连接
                   （复用 pcrtool 已有的 ADB 连接方式）

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
一、为什么需要这个模块（重启模拟器后连不上的根因）
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
本工具原来把 adb serial 写死在 probe_config.json（device.serial=127.0.0.1:7555）。
模拟器重启后：
  * 模拟器进程 PID 全部变化；
  * adb 端口可能漂移（实测本机 MuMu 12 同时监听 7555 / 16384，CLI 报 16384）；
  * adb server 里常残留旧的 offline 项。
=> 固定 serial 失效，采集启动时 `adb connect` / `get-state` 失败。

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
二、pcrtool 已有的连接方式（逆向自 gui_tauri.exe / worker / guide-dist）
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
1) 连接链 —— worker/session.cjs::ensure(serial)：
       adb connect <serial>
       adb -s <serial> get-state        必须 == "device"
   （再往后才是 root / pidof / forward / frida-server，本模块只复刻前两步，
     因为采集侧 frida_frame_probe.mjs 启动时会自己再做 forward。）

2) 设备检测 —— src/detect.rs（Rust，sysinfo 0.39.6 原生进程快照），
   gui_tauri.exe 常量区 0xBF40C8-0xBF41F0 原文：
       adb_port  is_android_started  is_process_started  adb_host_ip  127.0.0.1
       MuMu
       dnplayer  ldboxheadless  ldheadless
       ldconsole.exe   list2
       127.0.0.1:
       mumu  nemu
       MuMuManager.exe   mumu-cli.exe
       -v all
   即：**不靠进程名推端口**，而是：
       MuMu : 用 CreateToolhelp32Snapshot 枚举进程（mumu/nemu 前缀，兼容新旧两代
              进程名 NemuPlayer.exe -> MuMuPlayer.exe），定位 MuMuManager.exe /
              mumu-cli.exe，执行 `info -v all`，解析 JSON 里的
              adb_port / adb_host_ip / is_android_started / is_process_started，
              拼成 serial = <adb_host_ip>:<adb_port>。
       雷电 : `ldconsole.exe list2` 解析实例列表（更新日志特别说明「运行状态取错列
              导致未启动实例也被列出」），连接地址改为 127.0.0.1:5555 起，
              弃用 emulator-5554（会与 MuMu 设备名撞车连到另一台）。
   前端 main-C7x6vzSD.js 的下拉框 value 是 serial（不是 pid），选中即 connect。

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
三、本模块的增强：PID 下拉框 + 新版模拟器改名兼容
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
用户要的是「下拉框列出可检测到的模拟器 PID，用选中的 PID 连接」。ADB 本身
只认 serial 不认 PID，所以这里把 PID 作为**实例选择键**，由四路数据源解析出
该 PID 当前有效的 serial（按优先级合并、去重、可追溯）：

  [1] MuMu CLI（权威，完全不受进程名影响 —— 这是 MuMu 6.0+ 改名的答案）
      本机实测 `MuMuManager.exe info -v all` 返回：
        {"0": {"name":"MuMu模拟器12", "adb_host_ip":"127.0.0.1",
               "adb_port":16384, "pid":28068, "headless_pid":12556,
               "is_android_started":true, "is_process_started":true, ...},
         "1": {"name":"MuMu模拟器12-1", "adb_port":null, ...未启动}}
      => 一个实例直接给出 2 个 PID（主界面 pid + VM headless_pid）和 serial。
         未启动实例字段为 null，按 is_android_started / is_process_started 过滤。
      `MuMuManager.exe adb -v <index>` 亦可直接返回 {"adb_host","adb_port"}。

  [2] 雷电 CLI：`ldconsole.exe list2`，只保留运行中实例；端口优先取 netstat
      实际监听值，回退 5555 + 2*index（pcrtool 更新日志「5555 起」）。

  [3] 进程快照宽匹配（ctypes CreateToolhelp32Snapshot，与 pcrtool 同底层）：
      关键字 mumu/nemu/dnplayer/ldboxheadless/ldheadless/ldplayer/ldconsole/
      nox/bluestacks/hd-player/leidian/changzhi；并且**按 exe 路径**判断
      （含 netease / mumu / leidian / dnplayer / ldplayer / nox），
      即便新版把进程名彻底换掉，只要安装路径不变仍能识别。

  [4] adb devices 在线 serial 反查 PID（终极版本无关兜底）：
      对每个在线 serial 取端口 -> netstat 找监听该端口的 PID -> 登记。
      即使进程名、安装路径全变，只要 adb 在线就能列出对应 PID。

  另加 netstat PID->监听端口映射（实测 adb 端口由 MuMuVMMHeadless 12556 监听，
  而非主界面 MuMuPlayer 28068，所以必须做「同族 PID 的 serial 合并」）。

连接时复刻 pcrtool 的 connect + get-state，并补一步：
  * 先 `get-state` 预检，已是 device 就直接复用（不扰动已有连接）；
  * 否则 `adb disconnect <serial>` 清掉重启残留的 offline 项，再 connect；
  * 成功后可选 `pidof` 记录游戏状态、`forward tcp:<port>` 预建转发。

对外 API 均为纯函数、无 tkinter 依赖；_run() 可 mock，便于无设备单测。
"""

import ctypes
import glob
import json
import os
import re
import subprocess
import sys
from ctypes import wintypes

# ── 进程识别（pcrtool detect.rs 的 mumu/nemu/dnplayer/ldboxheadless/ldheadless，
#    另扩展常见模拟器，用于「新版改名」兜底） ──────────────────────────────
EMU_NAME_KEYWORDS = (
    "mumu", "nemu",                       # pcrtool：MuMu 新旧两代进程名前缀
    "dnplayer", "ldboxheadless", "ldheadless", "ldplayer", "ldconsole",  # 雷电
    "nox", "bluestacks", "hd-player", "leidian", "changzhi",             # 扩展兜底
)
# 注意：不要放 "netease" —— 网易云音乐(cloudmusic.exe / QtUnblockNeteaseMusic.exe)
# 也装在 Netease 目录下，会把一堆无关进程误列进模拟器 PID 下拉框。
EMU_PATH_KEYWORDS = (
    "mumu", "nemu", "leidian", "dnplayer", "ldplayer",
    "ldconsole", "nox", "bluestacks", "changzhi",
)
MUMU_CLI_NAMES = ("mumumanager.exe", "mumu-cli.exe")
LD_CLI_NAMES = ("ldconsole.exe",)

# 常见 adb 端口（用于优先级排序与最后兜底；实际以 CLI / netstat 为准）
COMMON_ADB_PORTS = (7555, 16384, 16448, 5555, 5557, 5559, 5561,
                    21503, 62001, 62025, 7556, 5556)
def _app_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))

DEFAULT_ADB = os.path.join(_app_dir(), "runtime", "adb", "adb.exe")

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


# ── 基础工具 ────────────────────────────────────────────────────────────
def _decode(b):
    if isinstance(b, str):
        return b
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", "replace")


def _run(cmd, timeout=10):
    """执行外部命令，返回 (returncode, 合并后的文本)。不弹控制台窗口。"""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, creationflags=_CREATE_NO_WINDOW)
        return p.returncode, _decode(p.stdout or b"")
    except subprocess.TimeoutExpired:
        return 124, "timeout"
    except FileNotFoundError:
        return 127, "command not found: %s" % (cmd[0] if cmd else "")
    except Exception as e:
        return 1, str(e)


def _clean(s):
    lines = [x.strip() for x in (s or "").strip().splitlines() if x.strip()]
    return lines[-1] if lines else ""


def _is_adb_like(port):
    return (port in COMMON_ADB_PORTS or 5550 <= port <= 5600 or
            7500 <= port <= 7600 or 16000 <= port <= 17000 or
            20000 <= port <= 22000 or 62000 <= port <= 62100)


# ── Windows 原生进程快照（与 pcrtool sysinfo 同底层，避免 tasklist 的 OEM 编码） ──
class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),      # ULONG_PTR
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),           # LONG
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def _kernel():
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    k.OpenProcess.restype = wintypes.HANDLE
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD)]
    return k


def _snapshot():
    """返回 [{pid, name, ppid, exe}, ...]；非 Windows / 失败返回 []。"""
    try:
        k = _kernel()
    except Exception:
        return []
    TH32CS_SNAPPROCESS = 0x00000002
    snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return []
    out = []
    e = _PROCESSENTRY32W()
    e.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    ok = k.Process32FirstW(snap, ctypes.byref(e))
    while ok:
        out.append({"pid": int(e.th32ProcessID), "name": e.szExeFile,
                    "ppid": int(e.th32ParentProcessID), "exe": ""})
        ok = k.Process32NextW(snap, ctypes.byref(e))
    k.CloseHandle(snap)
    # exe 路径（用于按安装目录判断模拟器，兼容进程名改名）；权限不足时留空
    for p in out:
        p["exe"] = _proc_exe(k, p["pid"])
    return out


def _proc_exe(k, pid):
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(32768)
        if k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
    except Exception:
        pass
    finally:
        try:
            k.CloseHandle(h)
        except Exception:
            pass
    return ""


def _looks_like_emulator(name, exe):
    return any(k in (name or "").lower() for k in EMU_NAME_KEYWORDS) or \
           any(k in (exe or "").lower() for k in EMU_PATH_KEYWORDS)


def _is_mumu_family(name, exe):
    """MuMu 同族判定：只认 mumu/nemu，不用宽泛的 netease。"""
    s = ((name or "") + " " + (exe or "")).lower()
    return "mumu" in s or "nemu" in s


# ── netstat：PID -> 监听的 TCP 端口 ───────────────────────────────────────
def _netstat_ports():
    rc, txt = _run(["netstat", "-ano", "-p", "TCP"], timeout=15)
    res = {}
    for line in txt.splitlines():
        up = line.upper()
        if "LISTENING" not in up and "侦听" not in line:
            continue
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP" or not parts[-1].isdigit():
            continue
        local = parts[1]
        if ":" not in local:
            continue
        ps = local.rsplit(":", 1)[-1]
        if not ps.isdigit():
            continue
        port = int(ps)
        if port < 1024:                 # 排除系统保留端口
            continue
        pid = int(parts[-1])
        res.setdefault(pid, [])
        if port not in res[pid]:
            res[pid].append(port)
    return res


# ── adb devices：在线/离线设备 ───────────────────────────────────────────
def _adb_devices(adb_path):
    if not adb_path:
        return []
    rc, txt = _run([adb_path, "devices"], timeout=12)
    states = ("device", "offline", "unauthorized", "recovery", "sideload", "no permissions")
    out = []
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in states:
            out.append((parts[0], parts[1]))
    return out


def _port_of_serial(serial):
    m = re.search(r":(\d+)\s*$", serial or "")
    return int(m.group(1)) if m else None


# ── 定位模拟器自带 CLI（pcrtool 的关键：靠 CLI 拿端口，不靠进程名） ────────
def _find_cli(snapshot, names):
    # 1) CLI 本身正在运行
    for p in snapshot:
        if p["name"].lower() in names and p.get("exe"):
            return p["exe"]
    # 2) 任一模拟器进程的同目录 / 父目录 / shell 子目录
    dirs = set()
    for p in snapshot:
        if p.get("exe") and _looks_like_emulator(p["name"], p["exe"]):
            d = os.path.dirname(p["exe"])
            up = os.path.dirname(d)
            dirs.update((d, up, os.path.join(up, "shell"), os.path.join(d, "shell")))
    for d in sorted(dirs):
        for n in names:
            c = os.path.join(d, n)
            if os.path.isfile(c):
                return c
    # 3) 常见安装根（多版本 MuMu / 雷电共存时也能找到）
    roots = (
        r"C:\Program Files\Netease", r"D:\Program Files\Netease",
        r"E:\Program Files\Netease", r"C:\Program Files (x86)\Netease",
        r"C:\Program Files\MuMu", r"D:\Program Files\MuMu",
        r"C:\leidian", r"D:\leidian", r"C:\Program Files\ldplayer",
        r"D:\Program Files\ldplayer", r"C:\ChangZhi", r"D:\ChangZhi",
    )
    for root in roots:
        if not os.path.isdir(root):
            continue
        for n in names:
            hits = glob.glob(os.path.join(root, "*", "shell", n)) + \
                   glob.glob(os.path.join(root, "*", n))
            if hits:
                return hits[0]
    return None


def _mumu_instances(snapshot):
    """调用 MuMuManager.exe / mumu-cli.exe `info -v all`，返回运行中实例。
    这是 MuMu 6.0+ / 12 换进程名后仍能正确拿到 PID 与 adb 端口的权威来源。"""
    cli = _find_cli(snapshot, MUMU_CLI_NAMES)
    if not cli:
        return []
    out = []
    # 参数按 MuMu 12 的 MuMuManager 实测；mumu-cli 若参数不同再退回长参数
    for args in (("info", "-v", "all"), ("info", "--vmindex", "all")):
        rc, txt = _run([cli] + list(args), timeout=12)
        try:
            data = json.loads(txt)
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for idx, v in data.items():
            if not isinstance(v, dict):
                continue
            if not (v.get("is_android_started") and v.get("is_process_started")):
                continue                      # 未启动实例字段为 null，必须过滤
            port, host = v.get("adb_port"), v.get("adb_host_ip") or "127.0.0.1"
            if not port:
                continue
            inst = "%s[实例%s]" % (v.get("name") or "MuMu", idx)
            pids = [x for x in (v.get("pid"), v.get("headless_pid"))
                    if isinstance(x, int) and x > 0]
            out.append({
                "name": v.get("name") or "MuMu", "instance": inst,
                "serial": "%s:%s" % (host, port), "pids": pids,
                "source": "MuMuManager info -v all",
            })
        if out:
            break
    return out


def _parse_ld_list2(txt):
    """解析 ldconsole.exe list2：
    列：index, name, topHwnd, boundHwnd, androidStarted, pid, vboxPid, ...
    pcrtool 更新日志特别指出「运行状态取错列会把未启动实例也列出」，
    这里按第 5 列(index 4) 判定，并对列数不足做容错。"""
    out = []
    for line in txt.splitlines():
        cols = [c.strip() for c in line.split(",")]
        if len(cols) < 5 or not cols[0].isdigit():
            continue
        idx = int(cols[0])
        name = cols[1] or ("雷电模拟器-%d" % idx)
        running = cols[4]
        if running not in ("0", "1", "2", "3", "true", "false"):
            # 列含义不确定时不误判为运行中，但仍登记（由 get-state 最终裁决）
            running_flag = None
        else:
            running_flag = running not in ("0", "false")
        if running_flag is False:
            continue
        pid = int(cols[5]) if len(cols) > 5 and cols[5].isdigit() else None
        vpid = int(cols[6]) if len(cols) > 6 and cols[6].isdigit() else None
        out.append({"name": name, "instance": "%s[实例%d]" % (name, idx),
                    "index": idx, "pids": [x for x in (pid, vpid) if x and x > 0],
                    "serial": "127.0.0.1:%d" % (5555 + 2 * idx)})
    return out


def _ld_instances(snapshot):
    cli = _find_cli(snapshot, LD_CLI_NAMES)
    if not cli:
        return []
    rc, txt = _run([cli, "list2"], timeout=12)
    return _parse_ld_list2(txt)


# ── 主入口：列出可检测到的模拟器 PID ─────────────────────────────────────
def list_emulator_processes(adb_path=None):
    """返回 [record, ...]，按「有明确 serial 的优先」排序。

    record = {
      pid      : int,                  # 下拉框的主键
      name     : str,                  # 进程名或实例名
      instance : str,                  # 实例标签（MuMu模拟器12[实例0] 等）
      ports    : [int, ...],           # 该 PID 监听的 TCP 端口
      serials  : [str, ...],           # 该 PID 直接关联的 adb serial（权威优先）
      sources  : [str, ...],           # 来源标签，便于追溯
    }
    """
    adb_path = adb_path or DEFAULT_ADB
    snap = _snapshot()
    ports_by_pid = _netstat_ports()
    devices = _adb_devices(adb_path)
    rec = {}
    kind_rank = {"instance": 0, "emulator": 1, "aux": 2}

    def touch(pid, name=None, instance=None, source=None, kind="aux"):
        if not isinstance(pid, int) or pid <= 0:
            return None
        r = rec.setdefault(pid, {"pid": pid, "name": "", "instance": "",
                                 "ports": [], "serials": [], "sources": [],
                                 "kind": "aux"})
        if name and not r["name"]:
            r["name"] = name
        if instance and not r["instance"]:
            r["instance"] = instance
        if source and source not in r["sources"]:
            r["sources"].append(source)
        if kind_rank[kind] < kind_rank[r["kind"]]:
            r["kind"] = kind
        for p in ports_by_pid.get(pid, []):
            if p not in r["ports"]:
                r["ports"].append(p)
        return r

    def add_serial(r, s):
        if r is not None and s and s not in r["serials"]:
            r["serials"].append(s)

    # [3] 进程快照宽匹配（含路径判断，抗新版改名）
    for p in snap:
        if _looks_like_emulator(p["name"], p["exe"]):
            name_hit = any(k in p["name"].lower() for k in EMU_NAME_KEYWORDS)
            touch(p["pid"], name=p["name"], source="进程快照",
                  kind="emulator" if name_hit else "aux")

    # [1] MuMu CLI —— 权威：实例名 + serial + 两个 PID
    for inst in _mumu_instances(snap):
        for pid in inst["pids"]:
            r = touch(pid, name=inst["name"], instance=inst["instance"],
                      source=inst["source"], kind="instance")
            add_serial(r, inst["serial"])
        # 即使 CLI 给的 PID 与快照不一致，也把同族进程补上 serial
        # （只认 mumu/nemu，避免把 Netease 目录下的云音乐等无关进程拉进来）
        for p in snap:
            if _is_mumu_family(p["name"], p["exe"]):
                add_serial(touch(p["pid"], name=p["name"], source="MuMu 同族"),
                           inst["serial"])

    # [2] 雷电 CLI —— list2 + 5555+2*index；端口以 netstat 实测优先
    for inst in _ld_instances(snap):
        pids = inst["pids"] or [p["pid"] for p in snap
                                if any(k in p["name"].lower() for k in ("dnplayer", "ldbox", "ldhead"))]
        for pid in pids:
            r = touch(pid, name=inst["name"], instance=inst["instance"],
                      source="ldconsole list2", kind="instance")
            # netstat 里该族进程监听的疑似 adb 端口优先于推算端口
            for q in rec.values():
                for port in q["ports"]:
                    if _is_adb_like(port) and 5550 <= port <= 5600:
                        add_serial(r, "127.0.0.1:%d" % port)
            add_serial(r, inst["serial"])

    # [4] adb devices 在线 serial 反查 PID（终极版本无关兜底）
    for serial, state in devices:
        port = _port_of_serial(serial)
        if not port:
            continue
        owners = [pid for pid, ps in ports_by_pid.items() if port in ps]
        for pid in owners:
            r = touch(pid, source="adb devices 反查(%s)" % state, kind="emulator")
            if state == "device":
                add_serial(r, serial)
        # 找不到监听进程（例如网络 adb 真机）时不造伪 PID；该 serial 仍会由
        # resolve_serials() 里的 _adb_devices() 作为候选用上。

    # 由 netstat 端口补候选 serial（顺序靠后，仅疑似 adb 端口）
    for r in rec.values():
        for port in sorted(r["ports"], key=lambda x: (not _is_adb_like(x), x)):
            if _is_adb_like(port):
                add_serial(r, "127.0.0.1:%d" % port)

    # 仅路径命中的通用辅助进程（crashpad_handler 等）不进下拉框：它们的
    # serial 已通过同族合并给了实例 PID，单独列出只会干扰选择。
    # 但若该 PID 同时被 CLI / adb devices 明确登记，仍保留（应对新版改名）。
    authoritative = ("MuMuManager", "ldconsole", "adb devices")
    result = [r for r in rec.values()
              if r["kind"] != "aux" or
              any(a in " ".join(r["sources"]) for a in authoritative)]
    result.sort(key=lambda r: (kind_rank[r["kind"]], not bool(r["serials"]),
                               -len(r["serials"]), r["name"].lower(), r["pid"]))
    return result


# ── 由选中的 PID 解析候选 serial ─────────────────────────────────────────
def resolve_serials(pid, records, adb_path=None, config_serial=None,
                    manual_serial=None):
    """返回 [{serial, why}, ...]（按优先级、去重）。

    选中 PID 的权威 serial > 全族 serial > 该 PID 的疑似 adb 端口 >
    adb devices 在线项 > 配置历史 > 常见端口。手动输入优先级最高。"""
    adb_path = adb_path or DEFAULT_ADB
    records = records or []
    seen = set()
    out = []

    def add(s, why):
        if s and s not in seen:
            seen.add(s)
            out.append({"serial": s, "why": why})

    if manual_serial:
        add(manual_serial.strip(), "手动输入")

    sel = next((r for r in records if r["pid"] == pid), None)
    if sel:
        for s in sel["serials"]:
            add(s, "选中 PID %d 关联（%s）" % (pid, "/".join(sel["sources"]) or "-"))
    # 同族合并：实测 adb 端口由 headless 进程监听，主界面 PID 自身没有
    for r in records:
        if r["pid"] != pid:
            for s in r["serials"]:
                add(s, "同族 PID %d 关联" % r["pid"])
    if sel:
        for port in sel["ports"]:
            if _is_adb_like(port):
                add("127.0.0.1:%d" % port, "选中 PID 监听端口 %d" % port)
    for serial, state in _adb_devices(adb_path):
        add(serial, "adb devices (%s)" % state)
    if config_serial:
        add(config_serial, "配置 device.serial")
    for port in COMMON_ADB_PORTS:
        add("127.0.0.1:%d" % port, "常见 adb 端口")
    return out


# ── 连接（复刻 pcrtool session.cjs::ensure 的 connect + get-state） ────────
def connect(pid=None, records=None, adb_path=None, config_serial=None,
            manual_serial=None, package=None, frida_port=None,
            log=None, max_candidates=14, timeout=8):
    """按选中 PID 解析出的 serial 逐个尝试连接。

    流程（每个候选）：
      1) `adb -s <s> get-state`，已是 device -> 直接成功（不扰动已有连接）
      2) 否则 `adb disconnect <s>` 清掉重启残留的 offline 项
      3) `adb connect <s>` -> `adb -s <s> get-state` 必须为 "device"
    成功后可选记录游戏 pid 与预建 frida forward（失败不影响连接结果）。

    返回 {ok, serial, pid, game_pid, message, tried, candidates}
    """
    log = log or (lambda s: None)
    adb_path = adb_path or DEFAULT_ADB
    if not os.path.isfile(adb_path):
        return {"ok": False, "serial": None, "pid": pid, "game_pid": None,
                "tried": [], "candidates": [],
                "message": "连接失败：找不到 adb.exe（%s）" % adb_path}

    cands = resolve_serials(pid, records, adb_path, config_serial, manual_serial)
    tried = []
    log("[连接] 选中 PID=%s，共解析出 %d 个候选 adb 地址" %
        (pid if pid is not None else "(未选)", len(cands)))
    for c in cands[:max_candidates]:
        s, why = c["serial"], c["why"]
        # 1) 预检：已在线就不动
        rc0, t0 = _run([adb_path, "-s", s, "get-state"], timeout=6)
        st0 = _clean(t0)
        if rc0 == 0 and st0 == "device":
            log("        %s  已在线(device)，复用现有连接  [%s]" % (s, why))
            return _finish(True, s, pid, package, frida_port, adb_path,
                           tried, cands, log, "已在线(device)")
        # 2) 仅当该 serial 在 adb devices 里明确是 offline 残留时才清理。
        #    v3.7：不能无条件 adb disconnect —— 该 serial 可能正被 pcrtool
        #    或其它 frida 客户端使用，断开会连带扰动已建立的会话。
        states = dict(_adb_devices(adb_path))
        if states.get(s) == "offline":
            _run([adb_path, "disconnect", s], timeout=6)
            log("        %s  清理 offline 残留  [%s]" % (s, why))
        # 3) pcrtool 的 connect + get-state
        rc, txt = _run([adb_path, "connect", s], timeout=timeout)
        detail = _clean(txt)
        if rc != 0 or re.search(
                r"cannot resolve|unable to connect|failed to connect|"
                r"no such host|refused|not found", detail, re.I):
            tried.append({"serial": s, "stage": "connect", "detail": detail, "why": why})
            log("        %s  connect 失败：%s  [%s]" % (s, detail[:110], why))
            continue
        rc2, t2 = _run([adb_path, "-s", s, "get-state"], timeout=timeout)
        state = _clean(t2)
        if rc2 == 0 and state == "device":
            log("        %s  connect -> get-state=device ✓  [%s]" % (s, why))
            return _finish(True, s, pid, package, frida_port, adb_path,
                           tried, cands, log, "connect 成功")
        tried.append({"serial": s, "stage": "get-state",
                      "detail": state or detail, "why": why})
        log("        %s  get-state=%r（需 device）  [%s]" % (s, state, why))

    return {"ok": False, "serial": None, "pid": pid, "game_pid": None,
            "tried": tried, "candidates": cands,
            "message": "连接失败：%d 个候选地址均不可达（检查模拟器是否已启动）" % len(tried)}


def _server_procs(adb_path, serial):
    """只读枚举设备侧 frida-server 进程 -> [(pid, state, name), ...]。

    不用 `ps -A | grep -iE 'huabanxie|frida'`：那样只要输出里出现这几个字符
    就算「在跑」，会把已死/假死的残留实例、被截断的列、甚至 grep 自身算进来。
    这里解析 PID / STAT / NAME 三列，并显式排除僵尸态（Z/X）与 grep、ps。
    """
    rc, t = _run([adb_path, "-s", serial, "shell", "ps -A"], timeout=8)
    rows = []
    for ln in (t or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        f = s.split()
        # toybox ps -A: USER PID PPID VSZ RSS WCHAN ADDR S NAME（NAME 可能含空格）
        # 只认「第 2 列是纯数字」的行：宁可不认，也不能猜错 pid 去 kill。
        if len(f) < 9 or not f[1].isdigit():
            continue
        name = " ".join(f[8:])
        up = name.upper()
        if "GREP" in up or up.startswith("PS"):
            continue                                  # grep / ps 自身
        if "HUABANXIE" not in up and "FRIDA" not in up:
            continue
        # 状态列必须是单字符（S/R/D/Z/T...）；格式不认识就记 "?"（按存活处理，
        # 但后续仍需端口 LISTEN 才算就绪，不会单独造成假就绪）
        stt = f[7].upper() if len(f[7]) == 1 else "?"
        rows.append((int(f[1]), stt, name))
    return rows


def _port_listen_count(adb_path, serial, port):
    """只读统计端口处于 LISTEN(0A) 的 socket 数（tcp + tcp6）。

    只看「本地地址」的端口列且必须是 0A。旧实现用字符串 grep 端口 hex，
    远端端口恰好是 1234 的 TIME_WAIT / CLOSE_WAIT 连接会同样命中 —— 那是
    「假就绪」，会让 host 启动后立刻 Connection closed。
    """
    hexport = "%04X" % int(port)
    rc, t = _run([adb_path, "-s", serial, "shell",
                  "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"], timeout=8)
    n = 0
    for ln in (t or "").splitlines():
        f = ln.split()
        if len(f) < 4:
            continue
        # sl local_address rem_address st ...
        if f[3].upper() != "0A":
            continue
        if f[1].split(":")[-1].upper() == hexport:
            n += 1
    return n


def _server_state(adb_path, serial, port):
    """frida-server 真实可用性：进程是否存活 + 端口是否真的在 LISTEN。

    返回 {"ready","note","listens","alive":[pid],"stale":[pid]}。
    stale = 进程还在但端口没监听（残留/假死实例），必须先清掉再拉起。
    """
    port = int(port) if port else 1234
    procs = _server_procs(adb_path, serial)
    alive = [p for p in procs if p[1] not in ("Z", "X")]
    listens = _port_listen_count(adb_path, serial, port)
    st = {"ready": False, "listens": listens,
          "alive": [p[0] for p in alive], "stale": []}
    pids = ",".join(str(p[0]) for p in alive)
    if alive and listens > 0:
        st["ready"] = True
        st["note"] = "进程 pid=%s 在运行，端口 %d 处于 LISTEN" % (pids, port)
    elif alive:
        st["stale"] = [p[0] for p in alive]
        st["note"] = ("进程 pid=%s 仍在，但端口 %d 没有 LISTEN"
                      "（残留/假死实例，需清理后重启）" % (pids, port))
    elif listens > 0:
        st["ready"] = True
        st["note"] = "端口 %d 已 LISTEN（由其它进程提供，如 pcrtool 拉起的 server）" % port
    else:
        st["note"] = "未发现进程，端口 %d 也没有 LISTEN" % port
    return st


def _frida_server_status(adb_path, serial, port):
    """兼容旧调用点：返回 (ready, note)。判定口径见 _server_state()。"""
    st = _server_state(adb_path, serial, port)
    return st["ready"], st["note"]


def _kill_stale_server(adb_path, serial, port, pids, log=print):
    """清理「进程在、端口不监听」的残留实例。

    安全前提：只有确认该端口没有 LISTEN 才会走到这里 —— 此时没有任何客户端
    能连上这个实例，杀掉它不会打断 pcrtool 正在使用的会话。端口已 LISTEN 的
    server 一律复用、绝不重启。
    """
    if not pids:
        return False
    how, why = _fs_root_prefix(adb_path, serial)
    if how is None:
        log("        残留实例 pid=%s 无法清理（拿不到 root：%s）" % (pids, why))
        return False
    cmd = "kill -9 " + " ".join(str(p) for p in pids)
    if how == "su":
        cmd = "su -c '%s'" % cmd
    log("        清理残留实例（%s）：%s" % (why, cmd))
    _run([adb_path, "-s", serial, "shell", cmd], timeout=8)
    import time as _time
    for _ in range(6):
        _time.sleep(0.3)
        st = _server_state(adb_path, serial, port)
        if not st["alive"]:
            log("        残留实例已退出")
            return True
    log("        残留实例仍在（pid=%s），继续尝试拉起新实例" % pids)
    return False


FRIDA_SERVER_REMOTE = "/data/local/tmp/huabanxie-base"


def _fs_root_prefix(adb_path, serial):
    """判断以哪种方式拿到设备 root，返回 (mode, 说明)。

    mode = "su"    -> 用 `su -c '<cmd>'`（MuMu 12 实测可用）
    mode = "adbd"  -> adbd 本身已是 root，直接用普通 shell
    都拿不到 root 时返回 (None, 两种方式的实际输出)，**不执行 adb root**：
    那会重启 adbd、清空既有 tcp 转发，进而打断 pcrtool 的 session。
    """
    rc, t_su = _run([adb_path, "-s", serial, "shell", "su -c id"], timeout=8)
    if "uid=0" in (t_su or ""):
        return "su", "su -c"
    rc, t_plain = _run([adb_path, "-s", serial, "shell", "id"], timeout=8)
    if "uid=0" in (t_plain or ""):
        return "adbd", "adbd root"
    return None, "su -c -> %s ; id -> %s" % (
        _clean(t_su)[:40] or "无输出", _clean(t_plain)[:40] or "无输出")


def ensure_frida_server(adb_path, serial, port=1234, local_server=None,
                        log=print, wait_ms=8000):
    """确保设备侧 frida-server 在监听（只读检测 -> 必要时拉起）。

    为什么需要：模拟器重启后 frida-server 不会自启。此时 adb connect /
    get-state 全部成功、UI 也显示「连接成功」，但 addRemoteDevice 之后
    enumerateProcesses 立刻报 "Connection closed"，表现为「点采集没反应」。

    安全口径（与采集侧一致，绝不制造扰动）：
      1. 先只读检测：端口已 LISTEN -> 立即返回，**不重启、不重建**。
         这保证共用同一 server 的 pcrtool 不会被打断（它一断就会 unload/revert
         热点 hook -> 游戏中闪退）。
      1b. v4.1：进程还在但端口没有 LISTEN（残留/假死实例）-> 先 kill 掉再拉起。
         这类实例占着 socket 却不 accept，是「刚启动就 Connection closed」
         的主要来源；因为端口确实没有 LISTEN，清理它不会影响任何客户端。
      2. 仅在「没有可用监听」时才拉起；二进制已在设备上就复用，
         没有才从本机 runtime/frida/huabanxie-server 推一次。
      3. 只用 su -c 取 root，**绝不执行 adb root**（adb root 会重启 adbd，
         清空既有 tcp 转发并可能打断 pcrtool 的 session）。
    """
    import time as _time
    port = int(port or 1234)
    if not serial:
        return {"ok": False, "started": False,
                "note": "没有可用的 adb serial：请先点【连接模拟器】"}
    rc, t = _run([adb_path, "-s", serial, "get-state"], timeout=8)
    if rc != 0 or _clean(t) != "device":
        # 与 host 的 auto_connect 保持一致：离线就补一次 adb connect 再判，
        # 否则这里会比 host 更严，把本来能连上的 serial 挡在门外。
        _run([adb_path, "connect", serial], timeout=15)
        rc, t = _run([adb_path, "-s", serial, "get-state"], timeout=8)
    if rc != 0 or _clean(t) != "device":
        return {"ok": False, "started": False,
                "note": "ADB 未就绪（%s = %s）：请先点【连接模拟器】"
                        % (serial, _clean(t) or "no device")}
    st = _server_state(adb_path, serial, port)
    if st["ready"]:
        log("        frida-server 已就绪（%s）-> 复用，不重启" % st["note"])
        return {"ok": True, "started": False, "note": st["note"]}
    # v4.1：进程在、端口不监听 = 残留/假死实例。不清掉它，新实例会因端口
    # 被占（或旧实例占着 socket 却不 accept）而永远连不上，表现为
    # 「采集刚启动就 Connection closed 退出」。此处端口确认没有 LISTEN，
    # 不会影响任何正在工作的会话（含 pcrtool）。
    if st["stale"]:
        log("        %s" % st["note"])
        _kill_stale_server(adb_path, serial, port, st["stale"], log=log)
        st = _server_state(adb_path, serial, port)
        if st["ready"]:
            log("        frida-server 已就绪（%s）-> 复用，不重启" % st["note"])
            return {"ok": True, "started": False, "note": st["note"]}

    rc, t = _run([adb_path, "-s", serial, "shell", "ls " + FRIDA_SERVER_REMOTE],
                 timeout=8)
    has_bin = rc == 0 and FRIDA_SERVER_REMOTE in (t or "")
    if not has_bin:
        if not local_server or not os.path.isfile(local_server):
            return {"ok": False, "started": False,
                    "note": "设备上没有 %s，且本机缺少 runtime/frida/huabanxie-server"
                            "（请确认主包已完整解压，runtime/frida/ 下应有该文件）"
                            % FRIDA_SERVER_REMOTE}
        mb = os.path.getsize(local_server) / 1048576.0
        log("        设备上无 frida-server -> 推送本机副本（%.0f MB，首次较慢）…" % mb)
        rc, t = _run([adb_path, "-s", serial, "push",
                      local_server, FRIDA_SERVER_REMOTE], timeout=300)
        if rc != 0 or "error" in (t or "").lower() or "failed" in (t or "").lower():
            return {"ok": False, "started": False,
                    "note": "adb push 失败：%s" % (_clean(t)[:160] or ("rc=%s" % rc))}
        _run([adb_path, "-s", serial, "shell", "chmod 755 " + FRIDA_SERVER_REMOTE],
             timeout=8)
        log("        已推送并 chmod 755 %s" % FRIDA_SERVER_REMOTE)

    how, why = _fs_root_prefix(adb_path, serial)
    if how is None:
        return {"ok": False, "started": False,
                "note": "拿不到 root（%s）；frida-server 需要 root 才能 attach 应用进程。"
                        "请先用 pcrtool 连接一次（它会拉起 huabanxie-base），"
                        "或在模拟器设置里开启 root 后重试。" % why}

    start = "%s -l 0.0.0.0:%d -D" % (FRIDA_SERVER_REMOTE, port)
    # -D 之后再 `&` + 重定向：否则 adb shell 会一直挂着等 frida-server 的
    # stdout（实测 20 秒超时），UI 上就表现为「点了采集，转半天没动静」。
    bg = "nohup %s >/dev/null 2>&1 &" % start
    cmd = "su -c '%s'" % bg if how == "su" else bg
    log("        拉起 frida-server（%s）：%s" % (why, start))
    rc, t = _run([adb_path, "-s", serial, "shell", cmd], timeout=8)
    if rc != 124 and (t or "").strip():
        log("        start rc=%s %s" % (rc, _clean(t)[:120]))

    deadline = _time.time() + max(1.0, wait_ms / 1000.0)
    note = "尚未检测"
    while _time.time() < deadline:
        st = _server_state(adb_path, serial, port)
        note = st["note"]
        if st["ready"]:
            log("        frida-server 已启动（%s）" % note)
            return {"ok": True, "started": True, "note": note}
        _time.sleep(0.4)
    return {"ok": False, "started": True,
            "note": "已执行启动命令，但 %d ms 内未检测到端口 %d 进入 LISTEN（%s）。"
                    "可稍后重试：点【启动采集】会再次自动清理/拉起。" % (wait_ms, port, note)}


def package_names(value):
    names = value if isinstance(value, list) else [value]
    if not names or any(not isinstance(n, str) or not re.fullmatch(r"[A-Za-z0-9_.]+", n)
                        for n in names):
        raise ValueError("target.package 需要包名或非空包名列表")
    return list(dict.fromkeys(names))


def find_game(names, query):
    """按配置顺序匹配；只接受 pidof 的正整数结果。"""
    for name in names:
        rc, text = query(name)
        fields = _clean(text).split()
        if rc == 0 and fields and fields[0].isdecimal() and int(fields[0]) > 0:
            return name, int(fields[0])
    return None, None


def _finish(ok, serial, pid, package, frida_port, adb_path,
            tried, cands, log, how):
    game_pid = None
    if package:
        names = package_names(package)
        matched, game_pid = find_game(names, lambda name: _run(
            [adb_path, "-s", serial, "shell", "pidof", name], timeout=8))
        log("        游戏进程 pidof %s = %s" % (matched or ", ".join(names),
                                               game_pid or "未运行（尚未进游戏）"))
    if frida_port:
        # v3.7：adb forward 的【本机 TCP 端口全局唯一】。无条件重发 forward
        # 会抢占 pcrtool 已建立的 tcp:1234 转发，使其 frida session 断开、
        # unload 时 revert 热点 hook -> 游戏中闪退。先查 --list，已有就复用。
        pair = "tcp:%s tcp:%s" % (frida_port, frida_port)
        rc0, t0 = _run([adb_path, "forward", "--list"], timeout=8)
        rows = [" ".join(x.split()) for x in (t0 or "").splitlines() if x.strip()]
        hit = next((x for x in rows if pair in x), None)
        if hit:
            log("        frida forward %s 已存在 -> 复用（不抢占，保护已有会话）: %s"
                % (pair, hit))
        else:
            rc, t = _run([adb_path, "-s", serial, "forward",
                          "tcp:%s" % frida_port, "tcp:%s" % frida_port], timeout=8)
            log("        frida forward %s -> %s" %
                (pair, _clean(t) or ("rc=%s" % rc)))
    fs_ok, fs_note = _frida_server_status(adb_path, serial, frida_port or 1234)
    log("        frida-server: " +
        ("已就绪（%s）" % fs_note if fs_ok else "未就绪（%s）" % fs_note))
    msg = "连接成功：%s（%s，PID %s）" % (serial, how, pid if pid is not None else "-")
    if package:
        msg += "；游戏进程 %s" % (game_pid or "未运行")
    return {"ok": ok, "serial": serial, "pid": pid, "game_pid": game_pid,
            "tried": tried, "candidates": cands, "message": msg,
            "frida_server": fs_ok}


def disconnect(serial, adb_path=None):
    adb_path = adb_path or DEFAULT_ADB
    return _run([adb_path, "disconnect", serial], timeout=6)
