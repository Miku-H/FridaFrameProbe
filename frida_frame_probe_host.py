# -*- coding: utf-8 -*-
"""
frida_frame_probe_host.py -- Frida 帧探针 v0.5.0 的采集宿主（纯 Python + frida 绑定）

0.5.0 起取代 frida_frame_probe.mjs：不再需要 node.exe / node_modules，
直接使用 pip 安装的 frida（17.18.0）Python 绑定；打包后由主程序
（FridaFrameProbe.exe --host ...）或开发期
（py -3.14 frida_frame_probe_host.py ...）同一入口进入。

行为与原 mjs 宿主保持一致：
  * adb 幂等 connect / forward（已在线或已有转发就不动，避免打断 pcrtool）；
  * addRemoteDevice / enumerateProcesses 退避重试 4 次，仍失败 -> 退出码 3；
  * adb pidof 定位游戏主进程，attach 前校验 /proc/<pid>/stat 与模块映射；
  * 注入 agent（frida_frame_probe.js，前缀 __PROBE_CONFIG__）；
  * 收 probe:batch 样本 -> 换算派生字段 -> CSV / 控制台 / PROBE_UI| 行；
  * stdin 收到 q / stop / quit 优雅停止：先 rpc.stop 摘钩 -> 等 idle ->
    script.unload -> session.detach；不 removeRemoteDevice（不扰动 pcrtool）；
  * 退出码：0 正常停止 / 1 致命错误 / 2 目标进程问题 / 3 设备侧服务不可用。

运行： python frida_frame_probe_host.py [--config x.json] [--port 1234]
       [--pid N] [--package pkg] [--serial serial] [--mode attach|spawn]
       [--no-forward] [--seconds N] [--selftest] [--debug on|off]
       [--release] [--ui-json]
"""

import json
import math
import os
import re
import signal
import sys
import threading
import time
import traceback

IS_FROZEN = bool(getattr(sys, "frozen", False))
if IS_FROZEN:
    HERE = os.path.dirname(os.path.abspath(sys.executable))
else:
    HERE = os.path.dirname(os.path.abspath(__file__))

EXIT_SERVER_NOT_READY = 3
RETRY_DELAYS = [0, 400, 900, 1800]

CSV_COLS = [
    "seq", "kind", "label", "n",
    "t_dev_ms", "t_rel_ms", "dt_ms", "frame", "d_frame",
    "raw_a", "raw_b", "rest", "init_rest", "dt_fixed",
    "bm", "hook", "err", "t_host_ms",
    "l_dll", "delta0", "l_render", "gap",
]

UI_PREFIX = "PROBE_UI|"


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------

def _truthy(v, default=True):
    if v is None:
        return default
    s = str(v).strip().lower()
    if s in ("0", "false", "off", "no", "disabled"):
        return False
    return True


def parse_args(argv):
    o = {}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--no-forward":
            o["no-forward"] = "true"
            i += 1
            continue
        if a.startswith("--"):
            k = a[2:]
            if i + 1 < len(argv) and not argv[i + 1].startswith("--"):
                o[k] = argv[i + 1]
                i += 1
            else:
                o[k] = "true"
        i += 1
    return o


def stamp():
    t = time.time()
    lt = time.localtime(t)
    ms = int((t - int(t)) * 1000)
    return time.strftime("%Y%m%d_%H%M%S", lt) + "_%03d" % ms


def _is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def jstr(v):
    """尽量贴近 JS String(v) 的输出（用于控制台行与 CSV）。"""
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        if math.isnan(v):
            return "NaN"
        if math.isinf(v):
            return "Infinity" if v > 0 else "-Infinity"
        s = repr(v)
        if s.endswith(".0"):
            s = s[:-2]
        return s
    return str(v)


def pad(v, w):
    return jstr(v).rjust(w)


def f1(v):
    if v is None:
        return "     -"
    try:
        s = "%.1f" % float(v)
    except Exception:
        return "     -"
    return ("+" + s if float(v) >= 0 else s).rjust(7)


def fint(v):
    if v is None:
        return "    -"
    try:
        n = int(v)
    except Exception:
        return "    -"
    s = str(n)
    return ("+" + s if n >= 0 else s).rjust(6)


def to_fixed(v, digits):
    if v is None:
        return "NaN"
    try:
        return ("%." + str(digits) + "f") % float(v)
    except Exception:
        return "NaN"


class _TimerThread(threading.Thread):
    def __init__(self, host, interval, fn, name):
        super().__init__(name=name, daemon=True)
        self.host = host
        self.interval = interval
        self.fn = fn
        self.stop_evt = threading.Event()
        self.next_delay = 0.0

    def run(self):
        if self.next_delay:
            if self.stop_evt.wait(self.next_delay):
                return
        while not self.stop_evt.is_set():
            try:
                if self.fn() is False:
                    return
            except Exception:
                self.host._thread_exc(self.name)
            if self.stop_evt.wait(self.interval):
                return

    def cancel(self):
        self.stop_evt.set()


class _OneShot(threading.Thread):
    def __init__(self, delay, fn, name):
        super().__init__(name=name, daemon=True)
        self.delay = delay
        self.fn = fn
        self.stop_evt = threading.Event()

    def run(self):
        if not self.stop_evt.wait(self.delay):
            try:
                self.fn()
            except Exception:
                pass

    def cancel(self):
        self.stop_evt.set()


class ServerNotReady(Exception):
    pass


class ProbeHost(object):
    def __init__(self, argv):
        self.args = parse_args(argv)
        self.cfg_path = os.path.abspath(self.args.get("config") or os.path.join(HERE, "probe_config.json"))
        with open(self.cfg_path, "r", encoding="utf-8") as f:
            self.cfg = json.load(f)
        self.D = self.cfg.get("device") or {}
        self.T = self.cfg.get("target") or {}
        self.C = self.cfg.get("capture") or {}
        self.S = self.cfg.get("safety") or {}
        self.CONV = self.cfg.get("conversion") or {}

        self.adb = self._resolve_cfg_path(self.D.get("adb_path"))
        self.serial = self.args.get("serial") or self.D.get("serial")
        try:
            self.port = int(self.args.get("port") or self.D.get("frida_port") or 1234)
        except Exception:
            self.port = 1234
        self.host_name = self.D.get("frida_host") or "127.0.0.1"
        from emulator_adb import package_names
        self.packages = package_names(self.args.get("package") or self.T.get("package"))
        self.pkg = self.packages[0]
        self.pid_override = None
        if self.args.get("pid"):
            try:
                self.pid_override = int(self.args["pid"])
            except Exception:
                self.pid_override = None
        elif self.T.get("pid"):
            try:
                self.pid_override = int(self.T["pid"])
            except Exception:
                self.pid_override = None
        self.mode = self.args.get("mode") or self.T.get("mode") or "attach"
        self.auto_forward = ("no-forward" not in self.args) and (self.D.get("auto_forward") is not False)
        self.auto_connect = self.D.get("auto_connect") is not False
        try:
            self.detach_wait_ms = max(0, float(self.S.get("detach_wait_ms", 200)))
        except Exception:
            self.detach_wait_ms = 200
        try:
            self.ping_ms = max(100, float(self.S.get("heartbeat_ms") or 500))
        except Exception:
            self.ping_ms = 500
        self.ui_json = _truthy(self.args.get("ui-json"), True) if "ui-json" in self.args else False
        self.release = _truthy(self.args.get("release"), True) if "release" in self.args else False
        debug_arg = self.args.get("debug")
        self.debug_mode = True if debug_arg is None else _truthy(debug_arg, True)
        self.log_enable = self.debug_mode and (self.C.get("log_enable") is not False)
        self.csv_enable = self.debug_mode and (self.C.get("csv_enable") is not False)
        try:
            self.cli_seconds = float(self.args.get("seconds", 0)) if "seconds" in self.args else 0.0
        except Exception:
            self.cli_seconds = 0.0

        self.agent_path = os.path.join(HERE, "frida_frame_probe.js")

        # 日志 / CSV
        self.log_fd = None
        self.log_path = os.path.abspath(os.path.join(HERE, self.C.get("log_path") or "probe_run.log"))
        self.csv_fd = None
        self.csv_path = None
        self.csv_buf = []

        # 运行态
        self._oup = threading.Lock()
        self._rpc_lock = threading.Lock()
        self._sample_lock = threading.Lock()
        self.frida = None
        self.mgr = None
        self.dev = None
        self.session = None
        self.script = None
        self.started_at = time.time()
        self.last_sample_at = time.time()
        self.last_gap_report_at = 0.0
        self.total = 0
        self.rate = {"render": 0, "logic": 0}
        self.gap_count = 0
        self.max_gap_sec = 0.0
        self.gap_active = False
        self.got_sample = False
        self.conv = {"dec": None, "act": None, "rest": None,
                     "delta0": None, "l_render": None, "l_dll": None, "gap": None}
        self.frame_guard = {"render": None, "logic": None}
        self._stopping = False
        self._stop_done = threading.Event()
        self._exit_code = 0
        self._threads = []
        self._oneshots = []
        self._signal_thread_started = False

    # ---------------- 输出 ----------------
    def out(self, s):
        line = str(s)
        with self._oup:
            try:
                if sys.stdout is not None:
                    sys.stdout.write(line + "\n")
                    sys.stdout.flush()
                else:
                    os.write(1, (line + "\n").encode("utf-8", "replace"))
            except Exception:
                pass
            self._write_log(line)

    def err(self, s):
        line = str(s)
        with self._oup:
            try:
                if sys.stderr is not None:
                    sys.stderr.write(line + "\n")
                    sys.stderr.flush()
                else:
                    os.write(2, (line + "\n").encode("utf-8", "replace"))
            except Exception:
                pass
            self._write_log("[stderr] " + line)

    def _write_log(self, s):
        if self.log_fd is None:
            return
        try:
            self.log_fd.write(s + "\r\n")
            self.log_fd.flush()
        except Exception:
            pass

    def _open_log(self):
        if not self.log_enable:
            return
        try:
            mode = "w" if self.C.get("log_mode") == "overwrite" else "a"
            self.log_fd = open(self.log_path, mode, encoding="utf-8", newline="")
        except Exception:
            self.log_fd = None

    def _close_log(self):
        try:
            if self.log_fd is not None:
                self.log_fd.close()
        except Exception:
            pass
        self.log_fd = None

    def _reopen_log_for_crash(self):
        if self.log_fd is None and self.log_enable:
            try:
                self.log_fd = open(self.log_path, "a", encoding="utf-8", newline="")
            except Exception:
                pass

    # ---------------- CSV ----------------
    def _open_csv(self):
        if not self.csv_enable:
            return
        base = self.C.get("csv_path") or "frame_probe_log.csv"
        if self.C.get("csv_unique") is False:
            path = os.path.abspath(os.path.join(HERE, base))
        else:
            st = stamp()
            stem = re.sub(r"\.csv$", "", base, flags=re.I)
            path = os.path.abspath(os.path.join(HERE, stem + "_" + st + ".csv"))
            k = 2
            while os.path.exists(path):
                path = os.path.abspath(os.path.join(HERE, stem + "_" + st + "_" + str(k) + ".csv"))
                k += 1
        try:
            self.csv_fd = open(path, "w", encoding="utf-8", newline="")
            self.csv_fd.write("\ufeff" + ",".join(CSV_COLS) + "\r\n")
            self.csv_fd.flush()
            self.csv_path = path
            self.out(" csv      : " + path)
            self.out("----------------------------------------------------------------")
        except Exception:
            self.csv_fd = None

    def _flush_csv(self):
        if self.csv_fd is None or not self.csv_buf:
            return
        try:
            self.csv_fd.write("\r\n".join(self.csv_buf) + "\r\n")
            self.csv_fd.flush()
        except Exception:
            pass
        self.csv_buf = []

    def _close_csv(self):
        self._flush_csv()
        try:
            if self.csv_fd is not None:
                self.csv_fd.close()
        except Exception:
            pass
        self.csv_fd = None

    def _csv_row(self, s):
        if self.csv_fd is None:
            return
        rec = dict(s)
        rec["t_host_ms"] = int(time.time() * 1000)
        cells = []
        for k in CSV_COLS:
            v = rec.get(k)
            if v is None:
                t = ""
            elif isinstance(v, bool):
                t = "true" if v else "false"
            elif isinstance(v, float):
                t = "" if (math.isnan(v) or math.isinf(v)) else jstr(v)
            else:
                t = str(v)
            if any(ch in t for ch in (",", '"', "\r", "\n")):
                t = '"' + t.replace('"', '""') + '"'
            cells.append(t)
        self.csv_buf.append(",".join(cells))
        if len(self.csv_buf) >= 50:
            self._flush_csv()

    # ---------------- 换算 / 守卫 ----------------
    def _reset_frame_guard(self):
        self.frame_guard["render"] = None
        self.frame_guard["logic"] = None

    def _reset_conv(self):
        for k in self.conv:
            self.conv[k] = None

    def _check_frame_guard(self, s):
        k = s.get("kind")
        f = s.get("frame")
        if not _is_num(f) or not math.isfinite(f) or f < 0:
            return
        prev = self.frame_guard.get(k)
        self.frame_guard[k] = f
        if prev is None or f >= prev:
            return
        self.out("[GUARD ] %s frame went BACKWARDS %s -> %s  (another bm / stale object). "
                 "Baseline reset; L_render/gap for this step unused."
                 % (k, jstr(prev), jstr(f)))
        self._reset_conv()

    def _apply_conversion(self, s):
        if self.CONV.get("enable") is False:
            return s
        f = s.get("frame")
        if s.get("kind") == "render" and _is_num(f) and f >= 0:
            self.conv["dec"] = f
        if s.get("kind") == "logic":
            if _is_num(f) and f >= 0:
                self.conv["act"] = f
            r = s.get("rest")
            if _is_num(r) and math.isfinite(r):
                self.conv["rest"] = r
            if self.conv["rest"] is not None:
                try:
                    total_s = float(self.CONV.get("dll_total_seconds", 90) or 90)
                except Exception:
                    total_s = 90.0
                try:
                    fps = int(self.CONV.get("fps", 60) or 60)
                except Exception:
                    fps = 60
                self.conv["l_dll"] = int(total_s - self.conv["rest"]) * fps
        if self.conv["delta0"] is None and self.conv["dec"] is not None and self.conv["act"] is not None:
            self.conv["delta0"] = self.conv["dec"] - self.conv["act"]
            self.out("[conv  ] delta0 = decFrame0 - actFrame0 = %s - %s = %s   -> L_render = decFrame - delta0"
                     % (jstr(self.conv["dec"]), jstr(self.conv["act"]), jstr(self.conv["delta0"])))
        if s.get("kind") == "render" and _is_num(f) and f >= 0 and self.conv["delta0"] is not None:
            self.conv["l_render"] = f - self.conv["delta0"]
        if self.conv["l_render"] is not None and self.conv["act"] is not None:
            self.conv["gap"] = self.conv["l_render"] - self.conv["act"]
        s["l_dll"] = self.conv["l_dll"]
        s["delta0"] = self.conv["delta0"]
        s["l_render"] = self.conv["l_render"]
        s["gap"] = self.conv["gap"]
        return s

    # ---------------- 样本 ----------------
    def _raw_text(self, s):
        if s.get("err"):
            return "ERR=" + str(s["err"])
        if "raw_a" in s or "raw_b" in s:
            return ("raw_a=" + pad(s.get("raw_a"), 12) + " raw_b=" + pad(s.get("raw_b"), 12) +
                    " xor=" + pad(s.get("frame"), 10) + " bm=" + (s.get("bm") or "-"))
        if "rest" in s:
            return ("rest=" + pad(to_fixed(s.get("rest"), 5), 12) +
                    " init=" + pad(to_fixed(s.get("init_rest"), 5), 12) +
                    " dtf=" + pad(to_fixed(s.get("dt_fixed"), 7), 11) +
                    " bm=" + (s.get("bm") or "-"))
        return "counter-only bm=" + (s.get("bm") or "-")

    def _print_sample(self, s):
        is_render = s.get("kind") == "render"
        tag = "R" if is_render else "L"
        src = "decFrame" if is_render else "actFrame"
        cv = ""
        if s.get("l_render") is not None:
            cv = " | L_render=" + pad(s.get("l_render"), 9) + " gap=" + fint(s.get("gap"))
            if s.get("l_dll") is not None:
                cv += " L_dll=" + pad(s.get("l_dll"), 8)
        label = s.get("label") or s.get("kind")
        line = ("[" + str(label).ljust(6) + "]" +
                " " + tag +
                " seq=" + pad(s.get("seq"), 8) +
                " n=" + pad(s.get("n"), 6) +
                " t=" + pad(s.get("t_rel_ms"), 8) + "ms" +
                " dt=" + f1(s.get("dt_ms")) + "ms" +
                " " + src + "=" + pad(s.get("frame"), 9) +
                " df=" + fint(s.get("d_frame")) +
                " | " + self._raw_text(s) + cv)
        self.out(line)

    def handle_sample(self, s):
        with self._sample_lock:
            self.total += 1
            self.last_sample_at = time.time()
            self._check_frame_guard(s)
            self._apply_conversion(s)
            self._csv_row(s)
            k = s.get("kind")
            if k not in self.rate:
                self.rate[k] = 0
            self.rate[k] += 1
            try:
                every = int(self.C.get("console_every", 1) or 1)
            except Exception:
                every = 1
            n = s.get("n")
            if every <= 1 or (_is_num(n) and int(n) % every == 0):
                self._print_sample(s)
            if self.ui_json:
                try:
                    line = UI_PREFIX + json.dumps(s, ensure_ascii=False, separators=(",", ":")) + "\n"
                    if sys.stdout is not None:
                        sys.stdout.write(line)
                        sys.stdout.flush()
                    else:
                        os.write(1, line.encode("utf-8", "replace"))
                except Exception:
                    pass

    # ---------------- 主流程 ----------------
    def _resolve_cfg_path(self, p):
        if not p:
            return p
        if os.path.isabs(p):
            return p
        a = os.path.abspath(os.path.join(HERE, p))
        if os.path.exists(a):
            return a
        b = os.path.abspath(os.path.join(os.path.dirname(self.cfg_path), p))
        if os.path.exists(b):
            return b
        return os.path.abspath(p)

    def _adb_run(self, args, timeout=15):
        import subprocess
        try:
            r = subprocess.run([self.adb] + list(args), stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=timeout)
            out = r.stdout.decode("utf-8", "replace") if r.stdout else ""
            err = r.stderr.decode("utf-8", "replace") if r.stderr else ""
            return r.returncode, out, err
        except Exception as e:
            return 124, "", str(e)

    def _adb_text(self, tup):
        rc, so, se = tup
        return (so + " " + se).strip()

    def _adb_devices(self):
        if not self.adb:
            return "(adb_path not configured)"
        rc, so, se = self._adb_run(["devices", "-l"], timeout=15)
        return (so + " " + se).strip() or "(no output)"

    def _bail_adb(self, stage, tup):
        rc, so, se = tup
        txt = (so + " " + se).strip()
        self.out("[adb   ] %s FAILED for serial='%s'" % (stage, self.serial))
        self.out("[adb   ] available devices (copy one serial into device.serial / --serial):")
        for l in self._adb_devices().splitlines():
            self.out("         " + l)
        raise RuntimeError("ADB %s failed: %s  -> set device.serial to an online device from the list above"
                           % (stage, txt))

    @property
    def target_label(self):
        return self.pkg if self.mode == "spawn" else ", ".join(self.packages)

    def _adb_pidof(self, candidates=None):
        from emulator_adb import find_game
        if not self.adb:
            return None
        matched, pid = find_game(candidates or [self.pkg], lambda name: self._adb_run(
            ["-s", str(self.serial), "shell", "pidof", name], timeout=15)[:2])
        if matched:
            self.pkg = matched
        return pid

    def _proc_state(self, pid):
        if not self.adb:
            return {"ok": True, "st": "?", "note": "(no adb, skipped)"}
        rc, so, se = self._adb_run(["-s", str(self.serial), "shell", "cat", "/proc/%s/stat" % pid], timeout=10)
        t = (so or "").strip()
        if not t:
            return {"ok": False, "st": "missing", "note": "/proc/<pid>/stat 不可读"}
        m = re.search(r"^\d+\s+\([^)]*\)\s+(\S)", t)
        st = m.group(1) if m else "?"
        return {"ok": st not in ("Z", "X"), "st": st, "note": ""}

    def _crash_forensics(self, when):
        if not self.adb:
            return
        try:
            rc, so, se = self._adb_run(["-s", str(self.serial), "shell", "logcat -d -b crash -t 40"], timeout=8)
            t = ((so or "") + " " + (se or "")).strip()
            if not t or re.search(r"device .*not found|cannot connect|no devices|offline", t, re.I):
                self.out("[crash ] %s: device crash buffer empty "
                         "(多为 LMK 杀进程或已被清空；有 root 时可查 /data/tombstones)" % when)
                return
            self.out("[crash ] %s: device crash buffer tail —— 据此判断是工具读内存还是游戏自身崩" % when)
            lines = [x for x in re.split(r"\r?\n", t) if x.strip()][-20:]
            for ln in lines:
                self.out("[crash ]   " + ln)
        except Exception as e:
            self.out("[crash ] forensics unavailable: " + str(e))

    def _with_retry(self, label, fn, delays=None):
        ds = delays if isinstance(delays, list) and delays else RETRY_DELAYS
        last = None
        for i, d in enumerate(ds):
            if d:
                time.sleep(d / 1000.0)
            try:
                return fn(i)
            except Exception as e:
                last = e
                msg = str(e)
                if i < len(ds) - 1:
                    self.out("[retry ] %s 第 %d 次失败：%s  -> %dms 后重试" % (label, i + 1, msg, ds[i + 1]))
                else:
                    self.out("[retry ] %s 连续 %d 次失败：%s" % (label, len(ds), msg))
        raise last

    def _thread_exc(self, name):
        self._log_crash("thread " + name, sys.exc_info()[1])

    def _log_crash(self, tag, e):
        msg = "".join(traceback.format_exception(type(e), e, e.__traceback__)) if e is not None else "unknown"
        self._reopen_log_for_crash()
        self.err("[FATAL ] " + tag + ": " + msg)
        self.err(" Run log: " + (self.log_path if self.log_enable else "(disabled: debug mode OFF)"))
        if not self._stopping:
            threading.Thread(target=self.stop, args=(1,), daemon=True).start()

    # ---------------- 启动文案 ----------------
    def _banner(self):
        C = self.C
        capture_mode = str(C.get("mode") or "poll").lower()
        poll_ms = C.get("poll_ms", 5)
        if not self.release:
            self.out("================================================================")
            self.out(" RUN " + time.strftime("%Y-%m-%d %H:%M:%S") +
                     "   log_mode=" + str(C.get("log_mode") or "append"))
            self.out(" frida_frame_probe host (python) v0.5.0")
            self.out(" MODE=NO-AUTO-JUDGEMENT  (raw samples only, human compares)")
            self.out("================================================================")
            self.out(" config   : " + self.cfg_path)
            self.out(" agent    : " + self.agent_path)
            self.out(" host pid : %d  (for diagnostics / forced-kill tests)" % os.getpid())
            self.out(" runlog   : " + (self.log_path if self.log_enable else "(disabled: debug mode OFF)"))
            self.out(" device   : %s:%d  serial=%s" % (self.host_name, self.port, self.serial))
            self.out(" target   : mode=%s pkg=%s pid=%s module=%s" % (
                self.mode, self.target_label, jstr(self.pid_override) if self.pid_override is not None else "(auto)",
                self.T.get("module")))
            self.out(" hooks    : " + ", ".join(k for k, v in (self.cfg.get("hooks") or {}).items()
                                             if v.get("enable")))
            self.out(" capture  : mode=%s poll_ms=%s auto_stop=OFF (manual Q / Ctrl+C / UI stop)%s" % (
                capture_mode, poll_ms, ("  cli_limit=%ss" % jstr(self.cli_seconds)) if self.cli_seconds > 0 else ""))
            self.out(" debug    : " + ("ON" if self.debug_mode else "OFF") +
                     "  runlog=" + ("save" if self.log_enable else "off") +
                     " csv=" + ("save" if self.csv_enable else "off") +
                     ("  (from config; --debug not given)" if "debug" not in self.args else "  (--debug override)"))
            if not self.debug_mode:
                self.out("           debug mode OFF -> no probe_run.log / no CSV this run; capture still runs.")
            self.out(" safety   : map_check=%s heartbeat=%s ping_ms=%s detach_wait_ms=%s" % (
                str(self.S.get("map_check") is not False).lower(),
                str(self.S.get("heartbeat") is not False).lower(), jstr(self.ping_ms), jstr(self.detach_wait_ms)))
            self.out(" SAFETY   : " + (
                "PASSIVE capture (hook only reads args; no inline hook) -> closing the window is safe"
                if capture_mode == "poll" else
                "LEGACY hook mode: long-lived inline hooks -> MUST stop with Q / Ctrl+C, NEVER click X"))
            self.out(" NOTE     : NO auto-stop. This run continues until YOU stop it (Q / Ctrl+C / UI 停止).")
            self.out("           Wait for 'done.' / 'SAFE TO CLOSE THIS WINDOW NOW' before closing the window.")
            self.out("           If pcrtool is running, close its frida session or reuse the same port.")
            self.out("           t_dev_ms = Android 设备时钟, t_host_ms = 本机 PC 时钟；两者不同源，")
            self.out("           不可相减当作传输延迟。判断停滞只看各自域内的 dt_ms / 帧号是否推进。")
            self.out("----------------------------------------------------------------")
        else:
            self.out("================================================================")
            self.out(" Frida 帧探针 v0.5.0  |  渲染帧 / 逻辑帧实时显示")
            self.out("----------------------------------------------------------------")
            self.out(" device   : %s:%d  serial=%s" % (self.host_name, self.port, self.serial))
            self.out(" target   : %s   module=%s   capture=%s" % (self.target_label, self.T.get("module"), capture_mode))
            self.out(" debug    : " + ("ON  保存日志/CSV" if self.debug_mode else "OFF  不保存日志/CSV"))
            self.out(" 采集中不会自动结束；点【停止】或关闭窗口即可安全收尾。")
            self.out(" 取址方式：被动 Interceptor 挂在 Elements.Battle.BattleManager.Update")
            self.out("           （按 il2cpp 方法名解析，不写死 RVA；arg0 = bm）。")
            self.out(" 全程不扫描内存、不写游戏内存、不改战斗逻辑；hook 只读参数。")
            self.out("----------------------------------------------------------------")

    # ---------------- 一帧/一次流程 ----------------
    def _step_adb(self):
        if self.auto_connect and self.adb:
            rc, so, se = self._adb_run(["-s", str(self.serial), "get-state"], timeout=8)
            st = (so + " " + se).strip()
            if rc == 0 and st == "device":
                self.out("[adb   ] get-state %s -> device (already online, skip connect)" % self.serial)
            else:
                tup = self._adb_run(["connect", str(self.serial)], timeout=15)
                t = self._adb_text(tup)
                self.out("[adb   ] connect %s -> %s" % (self.serial, t or ("rc=%s" % tup[0])))
                if tup[0] != 0 or re.search(r"cannot resolve|unable to connect|failed to connect|no such host|refused|not found", t, re.I):
                    self._bail_adb("connect", tup)
        if self.auto_forward and self.adb:
            pair = "tcp:%d tcp:%d" % (self.port, self.port)
            lst = self._adb_run(["forward", "--list"], timeout=10)
            rows = [" ".join(x.split()) for x in self._adb_text(lst).splitlines() if x.strip()]
            hit = next((x for x in rows if pair in x), None)
            if hit:
                self.out("[adb   ] forward %s already present -> reuse (NO replace, keeps pcrtool session). owner: %s"
                         % (pair, hit))
            else:
                tup = self._adb_run(["-s", str(self.serial), "forward",
                                     "tcp:%d" % self.port, "tcp:%d" % self.port], timeout=15)
                t = self._adb_text(tup)
                self.out("[adb   ] forward %s -> %s" % (pair, t or ("rc=%s" % tup[0])))
                if tup[0] != 0 or re.search(r"not found|offline|cannot|error", t, re.I):
                    self._bail_adb("forward", tup)
        else:
            self.out("[adb   ] forward skipped (expects an existing one)")

    def _connect_frida(self):
        try:
            import frida
        except Exception as e:
            raise RuntimeError("无法加载 frida Python 绑定（%s）：请确认已安装 frida 或使用打包版" % e)
        self.frida = frida
        try:
            self.mgr = frida.get_device_manager()
        except Exception as e:
            raise RuntimeError("frida.get_device_manager() 失败：%s" % e)
        address = "%s:%d" % (self.host_name, self.port)
        try:
            self.dev = self._with_retry("addRemoteDevice(" + address + ")",
                                        lambda i: self.mgr.add_remote_device(address))
        except Exception as e:
            raise ServerNotReady("addRemoteDevice(%s) failed: %s  | check: adb devices / frida-server on device / port %d / forward"
                                 % (address, e, self.port))
        try:
            procs = self._with_retry("enumerateProcesses", lambda i: self.dev.enumerate_processes())
        except Exception as e:
            raise ServerNotReady("enumerateProcesses failed（已重试 %d 次）: %s  | 设备侧 frida-server 未运行 / 端口 %d 没有 LISTEN / 残留假死实例"
                                 % (len(RETRY_DELAYS), e, self.port))
        self.out("[frida ] remote device OK @ %s, processes=%d" % (address, len(procs)))
        return procs

    def _target_pid(self, procs):
        pid = self.pid_override
        if not pid and self.mode != "spawn":
            from_adb = self._adb_pidof(self.packages)
            if not from_adb:
                self.out("[target] adb pidof %s -> (空)：游戏主进程未运行 / 已闪退" % ", ".join(self.packages))
                self.out("----------------------------------------------------------------")
                self.out("[FATAL ] 未找到游戏主进程，本次工具尚未注入。")
                self.out("        处理：adb -s %s shell am force-stop %s" % (self.serial, self.pkg))
                self.out("              然后重新启动游戏；若反复闪退，重启 frida-server 清掉残留 session。")
                self.out("        若游戏确实在运行而 pidof 不可用，请用 --pid <pid> 强制指定。")
                return None
            pid = from_adb
            names = {p.pid: p.name for p in procs}
            self.out("[target] adb pidof %s -> %s   frida name=%s"
                     % (self.pkg, pid, json.dumps(names.get(pid, "(not in frida list)"), ensure_ascii=False)))
            self.out("[target] note: frida process name can be an app label, NOT the package name; pidof is authoritative")
        elif pid:
            self.out("[target] using configured/overridden pid=%s" % pid)
        if pid:
            ps = self._proc_state(pid)
            self.out("[target] /proc/%s/stat state=%s%s" % (pid, ps["st"], ("  " + ps["note"]) if ps["note"] else ""))
            if not ps["ok"]:
                self.out("----------------------------------------------------------------")
                self.out("[FATAL ] 游戏主进程 pid=%s 已死亡或处于僵尸态 (state=%s)。" % (pid, ps["st"]))
                self.out("        本次工具尚未注入，闪退发生在 attach 之前 —— 与本次运行无关。")
                self.out("        处理：adb -s %s shell am force-stop %s 后重新启动游戏；" % (self.serial, self.pkg))
                self.out("              若反复闪退，重启 frida-server 清掉残留 session。")
                self.out("        提示：停止本工具请按 Ctrl+C（不要直接点窗口 X 关闭）。")
                return None
            if self.adb:
                mod = self.T.get("module")
                rc, so, se = self._adb_run(["-s", str(self.serial), "shell",
                                            "grep -c %s /proc/%s/maps" % (mod, pid)], timeout=10)
                try:
                    n = int((so or "0").strip().splitlines()[0])
                except Exception:
                    n = 0
                if n > 0:
                    self.out("[target] %s mapped (%d segments) -> 游戏已就绪，可正常取 BM" % (mod, n))
                else:
                    self.out("[target] %s 尚未映射：游戏还在启动/加载中。" % mod)
                    self.out("         采集会先进入等待态，等模块加载完再挂 hook（不会报错、不会闪退）。")
        return pid

    def _attach(self, pid):
        if self.mode == "spawn":
            alive = self._adb_pidof()
            if alive:
                self.out("[FATAL ] 检测到游戏进程已在运行 (pid=%s)，可能正处于战斗中；" % alive)
                self.out("        已拒绝 spawn，避免扰动当前战斗。请使用 mode=attach（发布版默认）。")
                return None, 2
            try:
                pid = self.dev.spawn([self.pkg])
                self.out("[frida ] spawned pid=%s" % pid)
                self.session = self.dev.attach(pid)
                self.dev.resume(pid)
                self.out("[frida ] resumed")
            except Exception as e:
                raise RuntimeError("spawn/attach 失败：%s" % e)
            return pid, 0
        try:
            self.session = self.dev.attach(pid)
        except Exception as e1:
            msg1 = str(e1)
            if not re.search(r"No such process|Unable to write to process memory|not found", msg1):
                raise
            self.out("[frida ] attach failed: " + msg1)
            self.out("[frida ] 说明：进程在注入瞬间消失 = 游戏刚闪退。先抓设备崩溃现场，再重取 pid 重试一次。")
            self._crash_forensics("attach failed")
            p2 = self._adb_pidof()
            if not p2:
                self.out("[FATAL ] 重取 pid 为空：游戏已退出，本次工具未成功注入。")
                self.out("        处理：adb -s %s shell am force-stop %s 后重启游戏。" % (self.serial, self.pkg))
                return None, 2
            self.out("[frida ] retry attach with fresh pid=%s" % p2)
            pid = p2
            self.session = self.dev.attach(pid)
        return pid, 0

    def _on_detached(self, reason, crash=None):
        self.out("[frida ] SESSION DETACHED reason=%s  (expected on manual stop; 'application-requested' is normal here)"
                 % reason)
        if reason and reason != "application-requested":
            self._crash_forensics("unexpected detach (%s)" % reason)

    def _on_message(self, message, data):
        try:
            if not isinstance(message, dict):
                return
            mtype = message.get("type")
            if mtype == "error":
                self.err("[AGENT ERROR] " + str(message.get("description") or "") + "\n" + str(message.get("stack") or ""))
                return
            if mtype != "send":
                return
            p = message.get("payload")
            if not isinstance(p, dict):
                return
            t = p.get("type")
            if t == "probe:info":
                self.out("[INFO  ] " + str(p.get("msg")))
            elif t == "probe:error":
                self.out("[ERROR ] " + str(p.get("msg")))
            elif t == "probe:bm-change":
                self._reset_conv()
                self._reset_frame_guard()
                self.out("[conv  ] BM changed %s -> %s (%s); delta0 / L_render / gap baseline RESET"
                         % (p.get("prev") or "(first)", p.get("bm"), p.get("reason") or ""))
            elif t == "probe:batch" and isinstance(p.get("samples"), list):
                self.got_sample = True
                for s in p["samples"]:
                    if isinstance(s, dict):
                        self.handle_sample(s)
            else:
                self.out("[WARN  ] unhandled message type=%s" % t)
        except Exception as e:
            self._log_crash("on_message", e)

    def _rpc(self, name, *args):
        fn = getattr(self.script.exports_sync, name)
        with self._rpc_lock:
            return fn(*args)

    # ---------------- 定时任务 ----------------
    def _start_timers(self):
        # ping
        if self.S.get("heartbeat") is not False:
            def ping():
                if self._stopping:
                    return False
                try:
                    self._rpc("ping")
                except Exception:
                    pass
            th = _TimerThread(self, self.ping_ms / 1000.0, ping, "ping")
            self._threads.append(th)
            th.start()
        # rate
        if not self.release and self.C.get("rate_line") is not False:
            def rate_fn():
                parts = ["%s=%d/s" % (k, v) for k, v in self.rate.items()]
                self.out("[RATE  ] window~1s  " + "  ".join(parts) + "   (raw counts only, no judgement)")
                for k in list(self.rate):
                    self.rate[k] = 0
            th = _TimerThread(self, 1.0, rate_fn, "rate")
            th.stop_evt = th.stop_evt
            self._threads.append(th)
            th.start()
        # gap 诊断
        def gap_fn():
            if self._stopping:
                return False
            now = time.time()
            idle_sec = now - self.last_sample_at
            if idle_sec <= 3:
                self.gap_active = False
                return True
            if now - self.last_gap_report_at < 5:
                return True
            self.last_gap_report_at = now
            if not self.gap_active:
                self.gap_count += 1
                self.gap_active = True
            if idle_sec > self.max_gap_sec:
                self.max_gap_sec = idle_sec
            try:
                inf = self._rpc("info")
                ag = ("seq=%s paused=%s detached=%s bm=%s hook_free=%s long_hooks=%s"
                      % (inf.get("seq"), inf.get("paused"), inf.get("detached"),
                         inf.get("bm") or "null", inf.get("hook_free"), inf.get("long_hooks")))
            except Exception as e:
                ag = "rpc.info FAILED: " + str(e)
            self.out("[WARN  ] no samples for %.1fs (gap segment #%d; same pause reported every 5s)"
                     % (idle_sec, self.gap_count))
            self.out("         agent : " + ag)
            self.out("         fact  : frame counter not advancing in this window; no judgement made.")
            self.out("         check : battle paused / cutscene / app backgrounded? or agent detached?")
            return True
        th = _TimerThread(self, 1.0, gap_fn, "gap")
        self._threads.append(th)
        th.start()
        # 5s no-sample hint
        def hint():
            if not self.got_sample and not self._stopping:
                self.out("[HINT  ] no samples after 5s -> check: battle started? BM captured?")
                self.out('         try hooks.<kind>.read.kind="counter" to isolate hook-hit vs field-read')
                self.out("         check [ERROR] lines above for bm_null / bm_unmapped / address FAIL")
        oh = _OneShot(5.0, hint, "hint")
        self._oneshots.append(oh)
        oh.start()
        # CLI 限时（调试用）
        if self.cli_seconds > 0:
            self.out("[run   ] explicit --seconds %ss (DEBUG limit only; default has NO auto-stop)" % jstr(self.cli_seconds))
            def limit():
                self.out("[run   ] debug time limit reached, stopping gracefully")
                self.stop(0)
            oh = _OneShot(self.cli_seconds, limit, "limit")
            self._oneshots.append(oh)
            oh.start()
        else:
            self.out("[run   ] NO auto-stop. Runs until Q / Ctrl+C / UI 停止 (graceful detach on stop).")

    def _stdin_watch(self):
        try:
            for line in sys.stdin:
                k = line.strip().lower()
                if k in ("q", "stop", "quit"):
                    self.out("[run   ] stop requested by UI (stdin), stopping gracefully")
                    if not self._stopping:
                        threading.Thread(target=self.stop, args=(0,), daemon=True).start()
                    break
        except Exception:
            pass

    # ---------------- 优雅停止 ----------------
    def stop(self, exit_code=0):
        if self._stopping:
            return
        self._stopping = True
        self.out("----------------------------------------------------------------")
        self.out(" stopping... detaching hooks inside agent FIRST (avoids revert race)")
        for t in self._threads:
            try:
                t.cancel()
            except Exception:
                pass
        for t in self._oneshots:
            try:
                t.cancel()
            except Exception:
                pass
        if self.script is not None:
            try:
                n = self._rpc("stop", "host-stop")
                self.out("         agent detached listeners=%s" % n)
            except Exception as e:
                self.out("         (rpc.stop failed: %s)" % e)
            idle_ok = False
            for _ in range(20):
                try:
                    st = self._rpc("idle")
                    if not (isinstance(st, dict) and st.get("busy")):
                        idle_ok = True
                        break
                except Exception:
                    idle_ok = True
                    break
                time.sleep(0.1)
            self.out("         agent scan idle=%s (never unload inside Memory.scanSync)" % str(idle_ok).lower())
            if self.detach_wait_ms > 0:
                time.sleep(self.detach_wait_ms / 1000.0)
            try:
                self.script.unload()
            except Exception:
                pass
        if self.session is not None:
            try:
                self.session.detach()
            except Exception:
                pass
        self._flush_csv()
        if self.csv_fd is not None:
            try:
                self.csv_fd.close()
            except Exception:
                pass
            self.csv_fd = None
        run_sec = time.time() - self.started_at
        self.out(" total samples = %d   (CSV: %s)" % (
            self.total, self.csv_path if self.csv_enable else "disabled (debug OFF)"))
        self.out(" capture gaps  = %d continuous segment(s) >3s, longest = %.1fs, run = %.1fs"
                 % (self.gap_count, self.max_gap_sec, run_sec))
        self.out("                 (a single long pause is WARNed every 5s but counted as ONE segment;)")
        self.out("                  frame counter frozen = game paused/cutscene/backgrounded, NOT a tool error)")
        self.out(" done. Run log: " + (self.log_path if self.log_enable else "(disabled: debug mode OFF)"))
        self.out(" SAFE TO CLOSE THIS WINDOW NOW (frida session fully detached).")
        self._close_log()
        self._exit_code = exit_code
        self._stop_done.set()

    # ---------------- 自检 ----------------
    def _selftest(self):
        self._open_log()
        self._open_csv()
        self.out("----------------------------------------------------------------")
        self.out(" SELFTEST: synthetic samples, no frida / no device required")
        base = int(time.time() * 1000)
        demo = []
        for i in range(1, 4):
            f = 4566 + i
            demo.append({
                "seq": i * 2 - 1, "kind": "render", "label": "RENDER", "n": i,
                "t_dev_ms": base + i * 16, "t_rel_ms": i * 16, "dt_ms": None if i == 1 else 16.7,
                "frame": f, "d_frame": None if i == 1 else 1,
                "raw_a": 444444, "raw_b": 444444 ^ f,
                "bm": "0x7f00001000", "hook": "module+0x1983319", "err": None,
            })
            lf = 4560 + i
            demo.append({
                "seq": i * 2, "kind": "logic", "label": "LOGIC", "n": i,
                "t_dev_ms": base + i * 16 + 2, "t_rel_ms": i * 16 + 2, "dt_ms": None if i == 1 else 16.6,
                "frame": lf, "d_frame": None if i == 1 else 1,
                "rest": 90.0 - lf / 60.0, "init_rest": 90.0, "dt_fixed": 1.0 / 60,
                "bm": "0x7f00001000", "hook": "module+0x1983319", "err": None,
            })
        demo.append({
            "seq": 7, "kind": "render", "label": "RENDER", "n": 4,
            "t_dev_ms": base + 70, "t_rel_ms": 70, "dt_ms": 16.7,
            "frame": None, "d_frame": None, "bm": None,
            "hook": "module+0x1983319", "err": "bm_null",
        })
        for s in demo:
            self.handle_sample(s)
        self.out("----------------------------------------------------------------")
        self.out(" SELFTEST done, samples=%d (check alignment / CSV above)" % len(demo))
        ok = True
        c1 = [0]

        def f1_(i):
            c1[0] += 1
            if c1[0] < 3:
                raise RuntimeError("Connection closed")
            return "ok%d" % c1[0]
        r1 = self._with_retry("st-transient", f1_, [0, 1, 1, 1])
        self.out(" SELFTEST retry: 瞬断 2 次后成功 -> %s (calls=%d)" % (r1, c1[0]))
        ok = ok and r1 == "ok3" and c1[0] == 3
        c2 = [0]
        msg2 = None
        try:
            def f2_(i):
                c2[0] += 1
                raise RuntimeError("always closed")
            self._with_retry("st-dead", f2_, [0, 1])
        except Exception as e:
            msg2 = str(e)
        self.out(" SELFTEST retry: 始终失败 -> 抛错 '%s' (calls=%d)" % (msg2, c2[0]))
        ok = ok and msg2 == "always closed" and c2[0] == 2
        self.out(" SELFTEST retry: " + ("PASS" if ok else "FAIL"))
        self._close_csv()
        self._close_log()
        return 0 if ok else 1

    # ---------------- 入口 ----------------
    def run(self):
        self.started_at = time.time()
        self.last_sample_at = self.started_at
        self._open_log()
        try:
            self._banner()
            if "selftest" in self.args:
                return self._selftest()
            self._open_csv()
            if self.csv_fd is None and not self.csv_enable and not self.release:
                self.out("[info  ] CSV/log disabled (" +
                         ("log_enable/csv_enable=false in config" if self.debug_mode else "debug mode OFF") +
                         "). No files written this run.")
                self.out("----------------------------------------------------------------")
            # 1) adb
            self._step_adb()
            # 2) frida
            procs = self._connect_frida()
            # 3) target
            pid = self._target_pid(procs)
            if pid is None:
                return 2
            # 4) attach
            pid2, rc = self._attach(pid)
            if rc:
                return rc
            self.session.on("detached", self._on_detached)
            self.out("[frida ] attached session pid=%s" % getattr(self.session, "pid", pid2))
            # 5) agent
            with open(self.agent_path, "r", encoding="utf-8") as f:
                agent_src = f.read()
            src = ("globalThis.__PROBE_CONFIG__ = " +
                   json.dumps(self.cfg, ensure_ascii=False) + ";\n" + agent_src)
            self.script = self.session.create_script(src)
            self.script.on("message", self._on_message)
            self.script.set_log_handler(
                lambda level, text: self.out("[agent:%s] %s" % (level, text)) if text else None)
            self.script.load()
            # 确认 agent 实际进入的模式与取址方式
            try:
                inf = self._rpc("info")
                self.out("[agent ] mode=%s hook_free=%s long_hooks=%s bm_acquire=%s hook_acquire=%s inline_hooks=%s scan_rounds=%s%s"
                         % (inf.get("mode"), inf.get("hook_free"), inf.get("long_hooks"),
                            inf.get("bm_acquire", "?"),
                            ("yes(passive x%s)" % inf.get("hook_acquire_n")) if inf.get("hook_acquire") else "no",
                            inf.get("inline_hooks", "?"), inf.get("scan_rounds", "?"),
                            (" bm=" + str(inf.get("bm"))) if inf.get("bm") else " bm=(waiting for battle)"))
                if inf.get("bm_acquire") == "hook":
                    self.out("[safety] 0.5.0 取址：被动 Interceptor 挂在 Elements.Battle.BattleManager.Update"
                             "（按 il2cpp 方法名解析）；只读参数、不写游戏内存、不扫描内存、不改战斗逻辑。")
            except Exception as e:
                self.out("[agent ] info unavailable: " + str(e))
            self.out("----------------------------------------------------------------")
            self.out(" LOADED. Enter a battle. NO auto-stop: press Q (or UI 停止) to stop gracefully.")
            if not self.release:
                self.out(" Columns: n=per-kind trigger seq  dt=ms since prev same-kind  df=frame delta")
                self.out("          RENDER decFrame = *(bm+0x1e4) ^ *(bm+0x1e0)    : cumulative render counter")
                self.out("          LOGIC  actFrame = round((init_rest - rest)/dtf) : logical frame from restTime")
                self.out("          !! two DIFFERENT counters / different bases -> NEVER compare absolute values")
                self.out("          !! screen prints 1 of every N per-kind samples; CSV is ALWAYS full-rate")
            self.out("----------------------------------------------------------------")
            self._start_timers()
            threading.Thread(target=self._stdin_watch, name="stdin", daemon=True).start()
            # 信号（仅主线程可注册）
            def _sig(signum, frame):
                if not self._stopping:
                    threading.Thread(target=self.stop, args=(0,), daemon=True).start()
            try:
                signal.signal(signal.SIGINT, _sig)
                signal.signal(signal.SIGTERM, _sig)
            except Exception:
                pass
            while not self._stop_done.wait(0.5):
                pass
            return self._exit_code
        except ServerNotReady as e:
            self.err("[FATAL ] SERVER_NOT_READY: " + str(e))
            self.err("         设备侧 frida-server 不可用（未运行 / 残留假死 / 端口未 LISTEN）。")
            self.err("         UI 版会自动清理并重开一轮；仍失败时用 pcrtool 连一次（它会拉起 huabanxie-base）")
            self.err("         或手动：adb -s %s shell \"su -c 'killall huabanxie-base'\" 后重试。" % self.serial)
            self._crash_forensics("fatal: SERVER_NOT_READY")
            self._close_csv()
            self._close_log()
            return EXIT_SERVER_NOT_READY
        except Exception as e:
            self.err("[FATAL ] " + "".join(traceback.format_exception(type(e), e, e.__traceback__)))
            self._crash_forensics("fatal: " + str(e))
            self.err(" HINT: adb devices / adb -s %s get-state / frida-server -l 0.0.0.0:%d" % (self.serial, self.port))
            self.err("       若提示 Connection closed = 设备侧 frida-server 没在跑：")
            self.err("       UI 版点【启动采集】会自动拉起（需 root）；CLI 版手动启动 huabanxie-base。")
            self.err("       若报 No such process，多为游戏已闪退：先 am force-stop 后重启游戏。")
            self.err(" Run log: " + (self.log_path if self.log_enable else "(disabled: debug mode OFF)"))
            self._close_csv()
            self._close_log()
            return 1


def main(argv=None):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    try:
        host = ProbeHost(sys.argv[1:] if argv is None else argv)
    except Exception as e:
        try:
            sys.stderr.write("[FATAL ] 启动失败: %s\n%s\n" % (e, traceback.format_exc()))
            sys.stderr.flush()
        except Exception:
            pass
        return 1
    try:
        return host.run()
    except Exception as e:
        try:
            host.err("[FATAL ] " + "".join(traceback.format_exception(type(e), e, e.__traceback__)))
            host._close_csv()
            host._close_log()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
