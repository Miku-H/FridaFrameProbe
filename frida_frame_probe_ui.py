# -*- coding: utf-8 -*-
"""
frida_frame_probe_ui.py -- run_probe.bat 的图形界面版（只读显示，不改采集）

三个大数字分别显示：
  decFrame  累计渲染帧 = *(bm+0x1d4) ^ *(bm+0x1d0)        [RENDER 样本]
  actFrame  反推逻辑帧 = round((init_rest - rest)/dtFixed) [LOGIC 样本]
  restTime  剩余时间(s)= *(bm+0x1e8)  float32              [LOGIC 样本]

!! decFrame 与 actFrame 是【不同计数器、不同基数】，绝对值和 Δ 只作参考，
   不可直接比较。此前「3009 突然变 1430」的误读就是把两行混看造成的。

0.3.4：参考 repoA/repoB 的 C# 源码与 AutoTimeline 的换算实现后，
     把「渲染帧→逻辑帧」换算套用到本程序（换算由 host 侧派生，本 UI 只显示）：
       L_exact  = actFrame                        [权威，打轴用这个]
       L_dll    = int(90 - rest) * 60            [复刻 DLL getLFrame，整秒量化]
       L_render = decFrame - delta0              [渲染帧减基准差对齐]
       delta0   = decFrame0 - actFrame0          [首次成对样本自动取]
       gap      = L_render - actFrame            [演出/暂停时变大]
     60FPS 且逻辑未时停时 L_render≈L_exact；一旦脱钩只能信 L_exact。
     CSV 追加列 l_dll/delta0/l_render/gap，与屏幕显示同源、可追溯。

0.3.5：修复「重启模拟器后无法连接」+ 调试模式开关
     - 新增「模拟器 PID」下拉框 + 「连接模拟器」按钮 + 「刷新」+ 手动地址兜底。
       下拉按进程 PID 列出可检测到的模拟器实例，按钮用选中 PID 解析出的
       adb serial 执行连接，并给出成功/失败反馈。连接成功后【启动采集】
       以 --serial <serial> 覆盖配置里写死的旧地址。
       实现见 emulator_adb.py：复用 pcrtool 的 ADB 连接方式
       （worker/session.cjs::ensure 的 adb connect + get-state == device；
         src/detect.rs 的 sysinfo 原生进程枚举 + MuMuManager.exe info -v all /
         ldconsole.exe list2），并补上 pcrtool 没有的「重启后重新枚举」。
     - 新增「调试模式」总闸（默认关闭）：只有打开时才落盘 probe_run.log、
       采样 CSV、UI 错误日志；关闭时采集与屏幕显示完全照常，只是不写文件。
       由 --debug on|off 传给 host；不传该参数（原 run_probe.bat）行为不变。

0.4.0：修复「战斗中启动采集仍闪退」
     - 根因：0.3.6~0.3.9 的取址是「目标进程内全堆内存扫描」，每秒遍历所有
       rw- 大块，把 Unity 主线程饿到掉帧（实测 Choreographer Skipped 57~60
       frames），随后进程被系统当作无响应清理；无 tombstone / am_crash。
     - 改为 pcrtool 现场验证过的方案：两个常驻【被动】Interceptor
       （il2cpp+0x4985242 arg0 / il2cpp+0x4bc1fce this+0x160）直接取 bm，
       热路径只做指针比较；不扫描内存、不需要黑名单/重取。
     - 战斗外启动 = 等进战斗自动捕获；战斗中启动 = 立即捕获；
       换场由游戏自己送来新 bm（bm-change），基准自动重置。

0.4.1：修复「战斗前点采集 -> 流程自动停止 -> 进战斗读不到帧」
     - 现场证据（用户反馈日志）：host 起来后 0.2s 就 [FATAL] SERVER_NOT_READY
       （enumerateProcesses: Connection closed），CSV 只有表头 0 条样本。
     - 根因：0.3.9/0.4.0 的就绪检测用 `cat /proc/net/tcp | grep 04D2` 判端口。
       上一次会话断开后残留的 TIME_WAIT 连接里，【远端】端口同样是 1234，
       同样含 04D2 —— 于是「server 已就绪」被误报，UI 放行 host，
       host 立刻连不上退出。实测该设备当前就有这条 TIME_WAIT 记录。
     - 修复：1) 只认 LISTEN(0A) 且必须是本地端口列；解析 pid/stat/name，
              排除僵尸；「进程在但没 LISTEN」判为残留实例，先清掉再拉起；
            2) host 对 addRemoteDevice / enumerateProcesses 退避重试 4 次
              （0/400/900/1800ms），仍失败才返回专用退出码 3；
            3) UI 收到 exit 3 自动「清理残留 + 重新拉起 + 重开一轮」（仅一次），
              不再把「流程自己停了」甩给用户；
            4) agent 心跳加宽限（第一条 ping 到达前不判超时）——否则 host 首次
              ping 稍慢时 agent 会静默摘钩：界面还在等 BM，进战斗永远没帧；
            5) 两个被动 hook 首轮全挂不上时，用最新模块基址重试 3 次并明确报错。

0.3.9：修复「连接成功（frida-server 未运行）→ 点采集没反应」
     - 设备侧 frida-server 未运行时，host 会在 enumerateProcesses 阶段
       2 秒内以 "Connection closed" 退出；UI 只把状态改红，用户看到的就是
       「点了没反应」。现在点【启动采集】先做就绪检查，未就绪则自动拉起：
         1) 只读检测（进程在跑 / 端口在监听）→ 直接复用，绝不重启、
            不动 pcrtool 共用的 server（重启会打断它的 session -> 闪退）；
         2) 未就绪才 su -c 启动 /data/local/tmp/huabanxie-base（缺文件时从
            runtime/frida/huabanxie-server 推一次），绝不用 adb root（会重启
            adbd、清空 tcp 转发）；
         3) 起不来就弹窗写明原因 + 三条可选操作，并把按钮状态复原。
     - 日志「防刷屏冻结」改为只在采到过样本后才生效，致命/错误行永远可见；
       子进程退出时强制解冻，启动失败不再是一片空白。

运行： pyw -3.14 frida_frame_probe_ui.py   或双击 run_probe_ui.bat
依赖： 带 tkinter 的 Python 3.14（注意默认 python 3.13 无 tkinter）
       + probe_config.json 里的 device.node_exe / frida 模块 / adb_path
原理： 启动 `node.exe frida_frame_probe.mjs --config ... --ui-json`
       子进程，逐行读 stdout。PROBE_UI| 前缀 = 全量样本 JSON（不受屏幕抽样
       影响），其余行进日志区。采集/安全性/CSV/优雅停止全部由原 host 负责。
       不加 --ui-json 时原 run_probe.bat 行为完全不变。
"""

import json
import os
import queue
import subprocess
import sys
import threading
import time
import traceback
import tkinter as tk
from collections import deque
from tkinter import messagebox, ttk

# 打包成 exe 后 __file__ 位于 PyInstaller 运行时目录，
# 配置/脚本/runtime 都在 exe 同级目录，故一律以 exe 所在目录为基准。
if getattr(sys, "frozen", False):
    BASE = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(BASE, "probe_config.json")
MJS_PATH = os.path.join(BASE, "frida_frame_probe.mjs")
UI_PREFIX = "PROBE_UI|"

# 连接模块与 UI 同目录；用 importlib 单测加载本文件时也保证可导入。
if BASE not in sys.path:
    sys.path.insert(0, BASE)
try:
    import emulator_adb
    _EMU_IMPORT_ERR = ""
except Exception as _e:                       # 模块缺失时不让整个 UI 起不来
    emulator_adb = None
    _EMU_IMPORT_ERR = str(_e)

BG = "#0f1319"
PANEL = "#171e27"
CARD = "#1e2733"
FG = "#e6edf3"
MUTED = "#8b98a5"
BLUE = "#58a6ff"
GREEN = "#3fb950"
AMBER = "#d29922"
RED = "#f85149"

FONT_UI = ("Microsoft YaHei UI", 10)
FONT_SM = ("Microsoft YaHei UI", 9)
FONT_LBL = ("Microsoft YaHei UI", 11)
FONT_MONO = ("Consolas", 10)
FONT_BIG = ("Consolas", 42, "bold")
FONT_MID = ("Consolas", 20, "bold")

# 0.3.5 调试模式总闸（模块级，供 _excepthook 判断是否落盘 UI 错误日志）
DEBUG_MODE = False


def _excepthook(t, v, tb):
    msg = "".join(traceback.format_exception(t, v, tb))
    # 只有调试模式开启时才落盘；弹窗始终保留，保证出错可见。
    if DEBUG_MODE:
        try:
            with open(os.path.join(BASE, "probe_ui_error.log"), "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "\n" + msg + "\n")
        except Exception:
            pass
    try:
        messagebox.showerror("UI 错误", msg[-1500:])
    except Exception:
        pass


class ProbeUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Frida 帧探针 v0.4.2 · decFrame / actFrame / restTime")
        self.geometry("1120x880")
        self.minsize(940, 760)
        self.configure(bg=BG)

        self.cfg = self._load_cfg()
        self.node_exe = self._resolve_node()
        self.adb_path = self._resolve_adb()
        # 0.3.4：去掉 180 秒自动结束。采集持续到用户点【停止】。

        self.proc = None
        self.running = False
        self.preparing = False       # 0.3.9：正在检查/拉起设备侧 frida-server
        self.start_token = None
        # 0.4.1：exit 3（设备侧服务不可用）时自动恢复一次；不无限重启。
        self.recover_tried = False
        self.recovering = False
        self.user_stopped = False
        self.q = queue.Queue()
        self.csv_path = ""
        self.started_at = None
        self.last_sample_at = None
        self.log_frozen = False
        self.frozen_logs = []
        self.rate = {"render": deque(), "logic": deque()}
        self.dec = self.act = self.rest = None

        # 0.3.5 模拟器连接状态
        self.emu_procs = []          # emulator_adb.list_emulator_processes() 结果
        self.pid_map = {}            # 下拉显示串 -> PID
        self.connected_serial = None  # 连接成功后供 --serial 使用
        self.connecting = False

        # tk 变量
        self.var_dec = tk.StringVar(value="--")
        self.var_act = tk.StringVar(value="--")
        self.var_rest = tk.StringVar(value="--")
        self.var_delta = tk.StringVar(value="--")
        self.var_rrate = tk.StringVar(value="0")
        self.var_lrate = tk.StringVar(value="0")
        self.var_seq = tk.StringVar(value="--")
        self.var_bm = tk.StringVar(value="--")
        # 0.3.4 逻辑帧换算（host 侧派生，与 CSV 追加列同源）
        self.var_lrender = tk.StringVar(value="--")
        self.var_gap = tk.StringVar(value="--")
        self.var_ldll = tk.StringVar(value="--")
        self.var_delta0 = tk.StringVar(value="--")
        self.var_state = tk.StringVar(value="未启动")
        self.var_clock = tk.StringVar(value="")
        self.var_status = tk.StringVar(value="CSV: (未开始)")
        self.var_freeze = tk.StringVar(value="")
        self.var_top = tk.BooleanVar(value=True)
        self.var_autoscroll = tk.BooleanVar(value=True)
        self.var_freeze_scroll = tk.BooleanVar(value=True)
        # 0.3.5 新增
        self.var_pid = tk.StringVar(value="")
        self.var_manual = tk.StringVar(value="")
        self.var_conn = tk.StringVar(value="未连接")
        self.var_debug = tk.BooleanVar(
            value=bool((self.cfg.get("capture") or {}).get("debug_mode", False)))

        global DEBUG_MODE
        DEBUG_MODE = bool(self.var_debug.get())

        self._build_ui()
        self.attributes("-topmost", True)
        self.after(50, self._pump)
        self.after(250, self._tick)
        self.after(300, self._refresh_pids)      # 启动即自动枚举模拟器 PID
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._log("就绪：点【连接模拟器】→【启动采集】；点【停止】结束采集。")
        self._log("提示：decFrame 与 actFrame 是不同计数器，绝对值与 Δ 仅供参考，勿混看；打轴用 actFrame。")
        self._log("调试模式当前%s（%s）。重启模拟器后请先【刷新】再【连接模拟器】。" % (
            "开启" if DEBUG_MODE else "关闭",
            "保存日志/CSV" if DEBUG_MODE else "不落盘，仅屏幕显示"))

    # ---------------- 配置 ----------------
    def _load_cfg(self):
        try:
            with open(CFG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            messagebox.showerror("配置读取失败", "%s\n%s" % (CFG_PATH, e))
            return {}

    def _resolve_node(self):
        p = (self.cfg.get("device") or {}).get("node_exe") or os.path.join("runtime", "node", "node.exe")
        if not os.path.isabs(p):
            p = os.path.join(BASE, p)
        return p

    def _resolve_adb(self):
        """adb 可执行文件由发布包自带（与 pcrtool 同一连接方式）。"""
        p = (self.cfg.get("device") or {}).get("adb_path") or os.path.join("runtime", "adb", "adb.exe")
        if not os.path.isabs(p):
            p = os.path.join(BASE, p)
        return p

    # ---------------- 界面 ----------------
    def _btn(self, parent, text, cmd, color, state="normal"):
        return tk.Button(parent, text=text, command=cmd, state=state,
                         bg=color, fg="white", activebackground=color,
                         activeforeground="white", relief="flat", bd=0,
                         font=FONT_UI, padx=14, pady=5, cursor="hand2")

    def _chk(self, parent, text, var, cmd=None):
        return tk.Checkbutton(parent, text=text, variable=var, command=cmd,
                              bg=BG, fg=FG, selectcolor=CARD, activebackground=BG,
                              activeforeground=FG, bd=0, font=FONT_SM)

    def _card(self, parent, col, title, color, var, formula, note):
        c = tk.Frame(parent, bg=CARD, highlightbackground="#2a3542", highlightthickness=1)
        c.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 6, 0))
        tk.Label(c, text=title, bg=CARD, fg=color, font=FONT_LBL).pack(
            anchor="w", padx=14, pady=(12, 2))
        tk.Label(c, textvariable=var, bg=CARD, fg=color, font=FONT_BIG).pack(
            anchor="w", padx=14)
        tk.Label(c, text=formula, bg=CARD, fg=MUTED, font=FONT_MONO).pack(
            anchor="w", padx=14, pady=(2, 0))
        tk.Label(c, text=note, bg=CARD, fg=MUTED, font=FONT_SM).pack(
            anchor="w", padx=14, pady=(0, 12))
        return c

    def _build_ui(self):
        # ttk Combobox 深色配色（UI 其余控件仍是原生 tk，结构不变）
        try:
            style = ttk.Style(self)
            style.theme_use("clam")
            style.configure("TCombobox", fieldbackground=CARD, background=PANEL,
                            foreground=FG, arrowcolor=FG, bordercolor="#2a3542",
                            lightcolor=CARD, darkcolor=CARD)
            style.map("TCombobox", fieldbackground=[("readonly", CARD)],
                      foreground=[("readonly", FG)])
            self.option_add("*TCombobox*Listbox.background", CARD)
            self.option_add("*TCombobox*Listbox.foreground", FG)
            self.option_add("*TCombobox*Listbox.selectBackground", "#1f6aa5")
            self.option_add("*TCombobox*Listbox.selectForeground", "white")
        except tk.TclError:
            pass

        # 顶部
        hdr = tk.Frame(self, bg=BG)
        hdr.pack(fill="x", padx=14, pady=(12, 6))
        tk.Label(hdr, text="Frida 帧探针 · 实时显示", bg=BG, fg=FG,
                 font=("Microsoft YaHei UI", 15, "bold")).pack(side="left")
        self.lbl_dot = tk.Label(hdr, text="●", bg=BG, fg=MUTED, font=("Consolas", 16))
        self.lbl_dot.pack(side="left", padx=(10, 4))
        tk.Label(hdr, textvariable=self.var_state, bg=BG, fg=MUTED,
                 font=FONT_UI).pack(side="left")
        tk.Label(hdr, textvariable=self.var_clock, bg=BG, fg=MUTED,
                 font=FONT_MONO).pack(side="right")

        # 三张大数字卡片
        cards = tk.Frame(self, bg=BG)
        cards.pack(fill="x", padx=14, pady=6)
        for i in range(3):
            cards.columnconfigure(i, weight=1, uniform="c")
        self._card(cards, 0, "decFrame · 累计渲染帧", BLUE, self.var_dec,
                   "= *(bm+0x1d4) ^ *(bm+0x1d0)", "RENDER 样本 · XOR 帧计数（已渲染到第几帧）")
        self._card(cards, 1, "actFrame · 反推逻辑帧", GREEN, self.var_act,
                   "= round((init_rest − rest) / dt_fixed)", "LOGIC 样本 · 由剩余时间推算")
        self._card(cards, 2, "restTime · 剩余时间 (s)", AMBER, self.var_rest,
                   "= *(bm+0x1e8)  float32", "LOGIC 样本 · 战斗剩余秒数")

        # 醒目提示：两类帧号不可混看
        warn = tk.Frame(self, bg=PANEL)
        warn.pack(fill="x", padx=14, pady=(2, 6))
        tk.Label(warn, text="⚠ decFrame 与 actFrame 是不同计数器、不同基数：绝对值与 Δ 只作参考，"
                            "不可直接比较（勿把 actFrame 当成 decFrame 回退）。\n"
                            "   打轴请用 actFrame（剩余时间反推，权威）；L_render 是渲染帧减基准差的换算值，"
                            "仅在 60FPS 且逻辑未时停时 ≈ actFrame。",
                 bg=PANEL, fg=AMBER, font=FONT_SM, anchor="w",
                 justify="left").pack(fill="x", padx=10, pady=6)

        # ---- 0.3.4 渲染帧 -> 逻辑帧换算面板（反编译三方后套用） ----
        cv = tk.Frame(self, bg=PANEL)
        cv.pack(fill="x", padx=14, pady=(2, 6))
        tk.Label(cv, text="渲染帧 → 逻辑帧换算   (repoA/repoB C# 源码 + 本地 DLL IL)",
                 bg=PANEL, fg=FG, font=FONT_UI).pack(anchor="w", padx=10, pady=(8, 0))
        cvrow = tk.Frame(cv, bg=PANEL)
        cvrow.pack(fill="x", padx=10, pady=(2, 2))
        for label, var, color in (
            ("L_render = decFrame − Δ0", self.var_lrender, BLUE),
            ("gap = L_render − actFrame", self.var_gap, AMBER),
            ("L_dll = int(90−rest)×60", self.var_ldll, MUTED),
            ("Δ0 基准 (自动)", self.var_delta0, MUTED),
        ):
            f = tk.Frame(cvrow, bg=PANEL)
            f.pack(side="left", padx=(0, 22), pady=4)
            tk.Label(f, text=label, bg=PANEL, fg=MUTED, font=FONT_SM).pack(anchor="w")
            tk.Label(f, textvariable=var, bg=PANEL, fg=color, font=FONT_MID).pack(anchor="w")
        tk.Label(cv, text="权威 L_exact = actFrame = round((initRest − rest)/dtFixed)，"
                         "来自游戏内存，不硬编码 90。演出/暂停时 rest 冻结而渲染帧继续走，"
                         "gap 会变大 —— 此时只能信 actFrame。",
                 bg=PANEL, fg=MUTED, font=FONT_SM, anchor="w",
                 justify="left").pack(fill="x", padx=10, pady=(0, 8))

        # ---- 0.3.5 模拟器连接：PID 下拉 + 连接按钮（复用 pcrtool ADB 连接方式） ----
        conn = tk.Frame(self, bg=PANEL)
        conn.pack(fill="x", padx=14, pady=(2, 6))
        c1 = tk.Frame(conn, bg=PANEL)
        c1.pack(fill="x", padx=10, pady=(8, 2))
        tk.Label(c1, text="模拟器连接", bg=PANEL, fg=FG, font=FONT_UI).pack(side="left")
        tk.Label(c1, text="· 按 PID 选择实例（重启模拟器后请先【刷新】再【连接模拟器】）",
                 bg=PANEL, fg=MUTED, font=FONT_SM).pack(side="left", padx=(8, 0))
        self.lbl_conn = tk.Label(c1, textvariable=self.var_conn, bg=PANEL,
                                 fg=MUTED, font=FONT_UI)
        self.lbl_conn.pack(side="right")

        c2 = tk.Frame(conn, bg=PANEL)
        c2.pack(fill="x", padx=10, pady=(2, 4))
        tk.Label(c2, text="模拟器 PID", bg=PANEL, fg=MUTED, font=FONT_SM).pack(side="left")
        self.cmb_pid = ttk.Combobox(c2, textvariable=self.var_pid, state="readonly",
                                    width=64, font=FONT_MONO)
        self.cmb_pid.pack(side="left", padx=(8, 6))
        self.btn_refresh = self._btn(c2, "刷新", self._refresh_pids, "#3a4552")
        self.btn_refresh.pack(side="left", padx=(0, 6))
        self.btn_connect = self._btn(c2, "连接模拟器", self._connect_emu, "#1f6aa5")
        self.btn_connect.pack(side="left")

        c3 = tk.Frame(conn, bg=PANEL)
        c3.pack(fill="x", padx=10, pady=(0, 8))
        tk.Label(c3, text="或手动填 adb 地址", bg=PANEL, fg=MUTED,
                 font=FONT_SM).pack(side="left")
        self.ent_manual = tk.Entry(c3, textvariable=self.var_manual, width=24,
                                   bg=CARD, fg=FG, relief="flat", font=FONT_MONO,
                                   insertbackground=FG)
        self.ent_manual.pack(side="left", padx=(8, 4))
        tk.Label(c3, text="如 127.0.0.1:7555（下拉为空或端口特殊时的兜底）",
                 bg=PANEL, fg=MUTED, font=FONT_SM).pack(side="left", padx=(4, 0))

        # 辅助指标
        m = tk.Frame(self, bg=PANEL)
        m.pack(fill="x", padx=14, pady=4)
        for label, var, color in (
            ("Δ (dec − act)", self.var_delta, FG),
            ("RENDER /s", self.var_rrate, BLUE),
            ("LOGIC /s", self.var_lrate, GREEN),
            ("seq", self.var_seq, FG),
        ):
            f = tk.Frame(m, bg=PANEL)
            f.pack(side="left", padx=14, pady=8)
            tk.Label(f, text=label, bg=PANEL, fg=MUTED, font=FONT_SM).pack(anchor="w")
            tk.Label(f, textvariable=var, bg=PANEL, fg=color, font=FONT_MID).pack(anchor="w")
        f = tk.Frame(m, bg=PANEL)
        f.pack(side="left", padx=14, pady=8)
        tk.Label(f, text="bm", bg=PANEL, fg=MUTED, font=FONT_SM).pack(anchor="w")
        tk.Label(f, textvariable=self.var_bm, bg=PANEL, fg=FG,
                 font=FONT_MONO).pack(anchor="w")
        tk.Label(m, textvariable=self.var_freeze, bg=PANEL, fg=AMBER,
                 font=FONT_UI).pack(side="right", padx=14)

        # 控制行
        ctl = tk.Frame(self, bg=BG)
        ctl.pack(fill="x", padx=14, pady=(8, 4))
        self.btn_start = self._btn(ctl, "启动采集", self._start, "#1f6aa5")
        self.btn_start.pack(side="left")
        self.btn_stop = self._btn(ctl, "停止", self._stop, "#8a3a3a", state="disabled")
        self.btn_stop.pack(side="left", padx=6)
        self._btn(ctl, "打开 CSV", self._open_csv, "#2f6f9f").pack(side="left", padx=6)
        self._btn(ctl, "清空日志", self._clear_log, "#3a4552").pack(side="left", padx=6)
        self._chk(ctl, "调试模式（保存日志/CSV）", self.var_debug,
                  self._on_debug_toggle).pack(side="left", padx=(16, 4))
        self._chk(ctl, "日志自动滚屏", self.var_autoscroll).pack(side="left", padx=4)
        self._chk(ctl, "帧冻结时暂停滚屏", self.var_freeze_scroll).pack(side="left", padx=4)
        self._chk(ctl, "置顶", self.var_top, self._toggle_top).pack(side="left", padx=4)

        # 日志区
        logf = tk.Frame(self, bg=PANEL)
        logf.pack(fill="both", expand=True, padx=14, pady=6)
        ysb = tk.Scrollbar(logf, command=self._yview)
        ysb.pack(side="right", fill="y")
        xsb = tk.Scrollbar(logf, orient="horizontal", command=self._xview)
        xsb.pack(side="bottom", fill="x")
        self.txt_log = tk.Text(logf, bg="#0b0f14", fg="#c9d4e0",
                               insertbackground=FG, font=FONT_MONO, wrap="none",
                               height=12, relief="flat", yscrollcommand=ysb.set,
                               xscrollcommand=xsb.set)
        self.txt_log.pack(side="left", fill="both", expand=True)

        # 底部
        st = tk.Frame(self, bg=PANEL)
        st.pack(fill="x", padx=14, pady=(0, 10))
        tk.Label(st, textvariable=self.var_status, bg=PANEL, fg=MUTED,
                 font=FONT_SM, anchor="w").pack(fill="x", padx=8, pady=4)

    def _yview(self, *a):
        self.txt_log.yview(*a)

    def _xview(self, *a):
        self.txt_log.xview(*a)

    def _toggle_top(self):
        self.attributes("-topmost", bool(self.var_top.get()))

    # ---------------- 日志 ----------------
    def _log(self, text, force_scroll=False):
        self._append_log(text, force_scroll)

    def _append_log(self, text, force_scroll=False):
        if self.log_frozen and not force_scroll:
            # 冻结期间连 Text 都不插入：画面与滚动位置原样保持（与
            # render_frame_monitor 的「暂停定格」口径一致），恢复后补写。
            self.frozen_logs.append(str(text))
            if len(self.frozen_logs) > 200:
                del self.frozen_logs[:-200]
            return
        try:
            self.txt_log.insert("end", str(text) + "\n")
            n = int(self.txt_log.index("end-1c").split(".")[0])
            if n > 500:
                self.txt_log.delete("1.0", "%d.0" % (n - 400))
            if force_scroll or (self.var_autoscroll.get() and not self.log_frozen):
                self.txt_log.see("end")
        except tk.TclError:
            pass

    def _unfreeze_log(self, reason="帧计数恢复推进"):
        if not self.log_frozen:
            return
        self.log_frozen = False
        self.var_freeze.set("")
        pending = self.frozen_logs
        self.frozen_logs = []
        for t in pending:
            self._append_log(t, force_scroll=True)
        self._log("[UI] %s，日志自动滚屏已恢复" % reason, force_scroll=True)

    def _clear_log(self):
        self.txt_log.delete("1.0", "end")

    def _set_state(self, text, color):
        self.var_state.set(text)
        self.lbl_dot.configure(fg=color)

    def _set_conn(self, text, color):
        """0.3.5 连接状态反馈（成功绿 / 失败红 / 进行中黄）。"""
        self.var_conn.set(text)
        self.lbl_conn.configure(fg=color)

    # ---------------- 0.3.5 模拟器连接 ----------------
    def _refresh_pids(self):
        """后台线程枚举模拟器 PID，避免 netstat / CLI / adb 阻塞 UI。"""
        if self.connecting:
            return
        if emulator_adb is None:
            self._set_conn("连接模块不可用（见日志）", RED)
            self._log("[连接] 无法导入 emulator_adb：%s" % _EMU_IMPORT_ERR)
            return
        self.btn_refresh.configure(state="disabled")
        self._set_conn("正在检测模拟器进程…", AMBER)

        def work():
            try:
                procs = emulator_adb.list_emulator_processes(self.adb_path)
                self.q.put(("pids", {"ok": True, "procs": procs}))
            except Exception as e:
                self.q.put(("pids", {"ok": False, "error": str(e)}))

        threading.Thread(target=work, daemon=True).start()

    def _on_pids(self, data):
        self.btn_refresh.configure(state="normal")
        if not data.get("ok"):
            self._set_conn("检测失败（见日志）", RED)
            self._log("[连接] 进程检测异常：%s" % data.get("error"))
            return
        procs = data["procs"]
        self.emu_procs = procs
        old = self.var_pid.get()
        vals = []
        self.pid_map = {}
        for p in procs:
            nm = p.get("instance") or p.get("name") or "(unknown)"
            label = "PID %-7d %s" % (p["pid"], nm)
            if p.get("serials"):
                label += "  " + ",".join(p["serials"][:2])
            else:
                label += "  (无解析地址)"
            if p.get("kind") == "instance":
                label += "  ★"
            vals.append(label)
            self.pid_map[label] = p["pid"]
        if not vals:
            vals = ["(未检测到模拟器 PID)"]
            self.var_pid.set(vals[0])
            self._set_conn("未检测到模拟器进程（可手动填 adb 地址）", AMBER)
        else:
            self.var_pid.set(old if old in self.pid_map else vals[0])
            self._set_conn("检测到 %d 个模拟器 PID · 尚未连接" % len(vals), MUTED)
        self.cmb_pid["values"] = vals
        self._log("[连接] 检测到 %d 个模拟器 PID" % len(procs))
        self._log("        来源：进程快照 / MuMuManager info -v all / ldconsole list2 / adb devices 反查")
        for p in procs:
            self._log("        PID=%-7d %-22s %-24s serials=%s  [%s]" % (
                p["pid"], (p.get("name") or "-")[:22],
                (p.get("instance") or "-")[:24],
                ",".join(p.get("serials") or []) or "-",
                "/".join(p.get("sources") or [])))

    def _connect_emu(self):
        """用当前选中的 PID 解析 adb serial 并执行 pcrtool 式连接。"""
        if self.connecting:
            return
        if self.running:
            messagebox.showinfo(
                "请先停止采集",
                "采集中不能切换模拟器连接。\n请先点【停止】，连接成功后重新【启动采集】。")
            return
        if emulator_adb is None:
            messagebox.showerror("连接模块不可用", _EMU_IMPORT_ERR)
            return
        pid = self.pid_map.get(self.var_pid.get())
        manual = self.var_manual.get().strip() or None
        if pid is None and not manual:
            messagebox.showwarning(
                "未选择模拟器",
                "请在下拉框选择一个模拟器 PID，或填写 adb 地址（如 127.0.0.1:7555）。")
            return
        self.connecting = True
        self.btn_connect.configure(state="disabled")
        self.btn_refresh.configure(state="disabled")
        self._set_conn("连接中…", AMBER)
        self._log("[连接] 选中 PID=%s，手动地址=%s；开始解析 adb 地址…" %
                  (pid if pid is not None else "(未选)", manual or "-"))
        cfg_serial = (self.cfg.get("device") or {}).get("serial")
        pkg = (self.cfg.get("target") or {}).get("package")
        fport = (self.cfg.get("device") or {}).get("frida_port")

        def work():
            try:
                res = emulator_adb.connect(
                    pid=pid, records=self.emu_procs, adb_path=self.adb_path,
                    config_serial=cfg_serial, manual_serial=manual,
                    package=pkg, frida_port=fport,
                    log=lambda s: self.q.put(("line", s)))
                self.q.put(("conn", res))
            except Exception as e:
                self.q.put(("conn", {"ok": False, "tried": [],
                                     "message": "连接模块异常：%s" % e}))

        threading.Thread(target=work, daemon=True).start()

    def _on_conn(self, res):
        self.connecting = False
        self.btn_connect.configure(state="normal")
        self.btn_refresh.configure(state="normal")
        if res.get("ok"):
            self.connected_serial = res["serial"]
            self.cfg.setdefault("device", {})["serial"] = res["serial"]
            if res.get("frida_server") is False:
                # ADB 通了但 frida-server 没起来：明确告知，避免误以为已完全可用
                self._set_conn("⚠ " + res["message"] + " · frida-server 未运行", AMBER)
                self._log("[连接] ⚠ ADB 已连通，但设备侧 frida-server 未运行。")
                self._log("        0.3.9：点【启动采集】会自动尝试拉起它（需要设备 root）；"
                          "成功则直接开始采集，失败会弹窗说明原因。")
                self._log("        若想手动启动（与 pcrtool 的 huabanxie-base 同一个二进制）：")
                self._log('        adb -s %s shell "su -c \'/data/local/tmp/huabanxie-base '
                          '-l 0.0.0.0:1234 -D\'"' % res["serial"])
            else:
                self._set_conn("✓ " + res["message"], GREEN)
            self._log("[连接] ✓ " + res["message"])
            if res.get("game_pid"):
                self._log("[提示] 检测到游戏进程已在运行（可能正处于战斗中）。"
                          "0.4.0 用被动 hook 取址（与 pcrtool 同源），"
                          "战斗中启动同样安全，不必先退出战斗。")
            self._log("[连接] 【启动采集】将以 --serial %s 覆盖配置里的旧地址（修复重启后连不上）"
                      % res["serial"])
        else:
            self.connected_serial = None
            self._set_conn("✗ " + res["message"], RED)
            self._log("[连接] ✗ " + res["message"])
            for t in res.get("tried", [])[:10]:
                self._log("        %-22s %-12s %s" % (
                    t.get("serial", "-"), t.get("stage", "-"),
                    str(t.get("detail", ""))[:80]))
            self._log("[连接] 建议：确认模拟器已启动 → 点【刷新】重新枚举 PID → 再点【连接模拟器】")

    def _on_debug_toggle(self):
        """0.3.5 调试模式总闸：只有打开时才落盘日志/CSV。"""
        global DEBUG_MODE
        DEBUG_MODE = bool(self.var_debug.get())
        if DEBUG_MODE:
            self._log("[调试] 已开启：probe_run.log / 采样 CSV / UI 错误日志将落盘保存")
        else:
            self._log("[调试] 已关闭：不保存任何日志文件与 CSV（采集与屏幕显示照常）")

    # ---------------- 采集控制 ----------------
    def _start(self, recover=False):
        """0.3.9：先确保设备侧 frida-server 在跑，再启动 host。

        以前直接 Popen host：frida-server 没起来时 host 在 2 秒内
        enumerateProcesses 报 "Connection closed" 退出，用户看到的
        就是「点采集没反应」。现在把「检测/拉起 frida-server」放到
        后台线程，成功才真正启动采集，失败立刻弹窗说明原因。

        0.4.1：recover=True 表示这是「host 报 exit 3 后的自动恢复」，
        不重置计数器、失败时不再弹窗（避免连续打扰），只把原因写日志。
        """
        if self.running or self.preparing:
            return
        # 0.3.4：不再读取/传递自动结束秒数，host 默认永不自动结束
        for p, name in ((self.node_exe, "node.exe"), (MJS_PATH, "frida_frame_probe.mjs")):
            if not os.path.isfile(p):
                messagebox.showerror("缺少文件", "%s\n%s" % (name, p))
                return

        self.recovering = bool(recover)
        if not recover:
            self.recover_tried = False
        self.user_stopped = False

        self.start_token = object()
        tok = self.start_token
        self.preparing = True
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self._set_state("准备中 · 检查设备侧 frida-server"
                        + ("（自动恢复）" if recover else ""), AMBER)

        serial = self.connected_serial or (self.cfg.get("device") or {}).get("serial")
        fport = (self.cfg.get("device") or {}).get("frida_port") or 1234
        local_server = os.path.join(BASE, "runtime", "frida", "huabanxie-server")

        if emulator_adb is None:
            self._log("[准备] 连接模块不可用（%s），跳过 frida-server 检查" % _EMU_IMPORT_ERR)
            self.q.put(("ready", {"ok": True, "skipped": True, "tok": tok}))
            return

        def work():
            self.q.put(("line", "[准备] 检查设备侧 frida-server（serial=%s，端口 %s）…"
                               % (serial, fport)))
            try:
                res = emulator_adb.ensure_frida_server(
                    self.adb_path, serial, fport, local_server=local_server,
                    log=lambda s: self.q.put(("line", s)))
            except Exception as e:
                res = {"ok": False, "note": "准备 frida-server 时异常：%s" % e}
            res["tok"] = tok
            self.q.put(("ready", res))

        threading.Thread(target=work, daemon=True).start()

    def _on_ready(self, res):
        """frida-server 就绪检查回调（成功 -> 真正启动 host；失败 -> 明确报错）。"""
        tok = res.get("tok")
        if tok is not self.start_token or not self.preparing:
            return                                   # 已被取消/被新一轮取代
        self.preparing = False
        rec = self.recovering
        self.recovering = False
        if not res.get("ok"):
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            self._set_state("无法启动 · frida-server 未就绪", RED)
            note = res.get("note") or "未知原因"
            self._log("[准备] ✗ frida-server 未就绪：%s" % note, force_scroll=True)
            self._log("        采集依赖设备侧 frida-server；它没起来时 host 会在"
                      " enumerateProcesses 阶段直接退出（旧版看起来就是「点了没反应」）。",
                      force_scroll=True)
            if rec:
                # 自动恢复也失败：不再弹窗连环打扰，把可执行动作写清楚即可
                self._log("        [恢复] 自动恢复未成功。请用 pcrtool 连接一次游戏"
                          "（它会拉起 huabanxie-base），或在模拟器设置中确认已开启 root，"
                          "然后再点【启动采集】。", force_scroll=True)
                return
            messagebox.showerror(
                "无法启动采集：设备侧 frida-server 未运行",
                "%s\n\n"
                "已尝试自动拉起但未成功。可选：\n"
                "  1) 先点【连接模拟器】确认 ADB 在线，再点【启动采集】重试；\n"
                "  2) 用 pcrtool 连接一次游戏（它会启动 huabanxie-base）；\n"
                "  3) 模拟器设置里确认已开启 root。" % note)
            return
        if res.get("started"):
            self._log("[准备] ✓ 已自动拉起设备侧 frida-server（%s）"
                      % (res.get("note") or ""), force_scroll=True)
            self._log("[准备] 注意：本次是「冷启动」服务（原先没在跑）。冷启动要多占"
                      "一份服务端内存，若模拟器内存吃紧且游戏正在战斗中，"
                      "建议先打完本场再采集，或把 pcrtool 关掉减少占用。",
                      force_scroll=True)
        if rec:
            self._log("[恢复] ✓ 设备侧 frida-server 已可用，自动重开采集"
                      "（本轮恢复只做一次，仍失败就等你手动重试）", force_scroll=True)
        self._spawn_host()

    def _spawn_host(self):
        # --ui-json 必须放最后（parseArgs 会把下一个非 -- 参数当作它的值）。
        # 0.3.5：连接成功则用 --serial 覆盖配置里写死的旧 serial；
        #       --debug on|off 控制本轮是否落盘日志/CSV。
        cmd = [self.node_exe, MJS_PATH, "--config", CFG_PATH]
        if self.connected_serial:
            cmd += ["--serial", self.connected_serial]
        else:
            self._log("[提示] 尚未点【连接模拟器】；本次沿用配置 serial=%s。"
                      "若模拟器重启过，建议先连接再启动。" %
                      (self.cfg.get("device") or {}).get("serial"))
        cmd += ["--debug", "on" if self.var_debug.get() else "off"]
        cmd += ["--release"]      # 发布版：精简 host 的调试/测试阶段启动横幅
        cmd += ["--ui-json"]
        try:
            self.proc = subprocess.Popen(
                cmd, cwd=BASE,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                stdin=subprocess.PIPE, text=True, encoding="utf-8",
                errors="replace", bufsize=1,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception as e:
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            self._set_state("启动失败", RED)
            messagebox.showerror("启动失败", str(e))
            return

        self.running = True

        self.started_at = time.time()
        self.last_sample_at = None
        self.log_frozen = False
        self.frozen_logs = []
        self.csv_path = ""
        self.dec = self.act = self.rest = None
        self.rate = {"render": deque(), "logic": deque()}
        status0 = ("CSV: (本次启动后生成)" if self.var_debug.get()
                   else "调试模式关闭 · 不保存日志/CSV")
        for v, val in ((self.var_dec, "--"), (self.var_act, "--"),
                       (self.var_rest, "--"), (self.var_delta, "--"),
                       (self.var_seq, "--"), (self.var_bm, "--"),
                       (self.var_lrender, "--"), (self.var_gap, "--"),
                       (self.var_ldll, "--"), (self.var_delta0, "--"),
                       (self.var_status, status0),
                       (self.var_freeze, "")):
            v.set(val)
        self._set_state("启动中", AMBER)
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        threading.Thread(target=self._reader, daemon=True).start()
        self._log(">>> 启动: " + " ".join(cmd))
        self._log("[安全] 0.4.1 与 pcrtool 同源的取址方式：两个被动 Interceptor 从"
                  "正在执行的对象取 bm（il2cpp+0x4985242 的 arg0 / +0x4bc1fce 的 this+0x160）；"
                  "只读参数、不写游戏内存、不扫描内存、不改战斗逻辑。")
        self._log("[刷新] 0.4.1：战斗切换由游戏自己把新 bm 送过来（bm-change），"
                  "换算基准随之归零；一场打完帧号停住属正常，等下一场自动继续。")

    def _reader(self):
        p = self.proc
        try:
            for line in p.stdout:
                self.q.put(("line", line.rstrip("\r\n")))
        except Exception as e:
            self.q.put(("line", "[UI] reader error: %s" % e))
        try:
            code = p.wait()
        except Exception:
            code = -1
        self.q.put(("exit", code))

    def _stop(self):
        self.user_stopped = True        # 0.4.1：用户主动停 -> 不做自动恢复
        if self.preparing:
            # 正在检查/拉起 frida-server：直接作废这一轮，host 还没启动
            self.preparing = False
            self.start_token = None
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
            self._set_state("已取消启动", MUTED)
            self._log("[UI] 已取消本轮启动（未启动 host 进程）")
            return
        if not self.running or not self.proc:
            return
        self._set_state("正在停止…", AMBER)
        self.btn_stop.configure(state="disabled")
        p = self.proc
        try:
            p.stdin.write("q\n")
            p.stdin.flush()
        except Exception:
            pass

        def watchdog():
            try:
                p.wait(timeout=5)
            except Exception:
                pass
            if p.poll() is None:
                try:
                    p.terminate()
                    p.wait(timeout=3)
                except Exception:
                    pass
            if p.poll() is None:
                try:
                    p.kill()
                except Exception:
                    pass

        threading.Thread(target=watchdog, daemon=True).start()
        self._log("[UI] 已请求优雅停止（stdin q）；agent 会先自己摘掉两个被动 hook 再 detach")

    def _on_exit(self, code):
        self.running = False
        self.var_clock.set("")
        # 先解冻：否则退出原因会被「防刷屏冻结」吞掉，看起来像「点了没反应」
        self._unfreeze_log("子进程已结束")
        self._log("<<< 子进程结束 exit=%s；frida session 已 detach（关窗口安全）" % code,
                  force_scroll=True)

        # 0.4.1：exit 3 = 设备侧 frida-server 不可用（host 已重试 4 次仍连不上）。
        # 用户点的是「采集」，不是「诊断」——这里自动清理残留 + 重新拉起 + 重开一轮，
        # 而不是把「流程自己停了」丢给用户。
        if code == 3 and not self.user_stopped and not self.recover_tried:
            self.recover_tried = True
            self._set_state("设备侧服务异常 · 自动恢复中", AMBER)
            self._log("[恢复] 采集因设备侧 frida-server 不可用而中断（exit 3）。"
                      "现在先清理残留实例、重新拉起服务，再自动重开一轮采集…",
                      force_scroll=True)
            self.after(600, lambda: self._start(recover=True))
            return

        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        if code == 0:
            self._set_state("已停止 · exit 0", MUTED)
        elif code == 3:
            self._set_state("未能启动 · 设备侧 frida-server 起不来", RED)
            self._log("[原因] 重试 + 自动恢复后仍连不上设备侧服务。请："
                      "用 pcrtool 连接一次游戏（它会拉起 huabanxie-base）；"
                      "或在模拟器设置中确认已开启 root；然后重新点【启动采集】。",
                      force_scroll=True)
        else:
            self._set_state("已停止 · exit %s（原因见上一行）" % code, RED)

    def _open_csv(self):
        if not self.var_debug.get():
            messagebox.showinfo(
                "CSV",
                "调试模式未开启，本次没有保存 CSV。\n"
                "勾选「调试模式（保存日志/CSV）」后重新【启动采集】即可生成。")
            return
        p = self.csv_path
        if not p or not os.path.isfile(p):
            messagebox.showinfo("CSV", "本次尚未生成 CSV（或采集未开始）。\n目录：%s" % BASE)
            return
        try:
            os.startfile(p)
        except Exception:
            try:
                os.startfile(os.path.dirname(p))
            except Exception as e:
                messagebox.showerror("打开失败", str(e))

    def _on_close(self):
        self.user_stopped = True        # 0.4.1：关窗口期间不触发自动恢复
        if self.running and self.proc and self.proc.poll() is None:
            try:
                self.proc.stdin.write("q\n")
                self.proc.stdin.flush()
            except Exception:
                pass
            try:
                self.proc.wait(timeout=2)
            except Exception:
                pass
        self.destroy()

    # ---------------- 消息解析 ----------------
    def _pump(self):
        try:
            for _ in range(400):
                kind, payload = self.q.get_nowait()
                if kind == "line":
                    self._handle_line(payload)
                elif kind == "exit":
                    self._on_exit(payload)
                elif kind == "pids":
                    self._on_pids(payload)
                elif kind == "conn":
                    self._on_conn(payload)
                elif kind == "ready":
                    self._on_ready(payload)
        except queue.Empty:
            pass
        self.after(50, self._pump)

    def _handle_line(self, line):
        if line.startswith(UI_PREFIX):
            try:
                self._on_sample(json.loads(line[len(UI_PREFIX):]))
            except Exception:
                pass
            return
        s = line.strip()
        if s.startswith("csv      :"):
            self.csv_path = s.split(":", 1)[1].strip()
            self.var_status.set("CSV: " + self.csv_path)
        elif "no samples after 5s" in s or "waiting for BM" in s or "waiting up to" in s:
            self._set_state("等待进入战斗（BM 未捕获）", AMBER)
        elif "HOOK-BM ready" in s or "hook_acquire=yes" in s:
            # 0.4.0：与 pcrtool 同源的被动 hook 已就位，等这场战斗把 BM 交过来
            self._set_state("就绪 · 已被动监听（等进战斗）", GREEN)
        elif "BM released" in s or "BM changed" in s or "baseline RESET" in s \
                or "new battle on the same BM" in s:
            # 战斗切换：帧号与换算基准会重新建立
            self._set_state("战斗切换 · 已锁定新 BM", AMBER)
        elif "REJECTED" in s:
            # 0.3.8（scan legacy）：已结束战斗残留的 BattleManager 被否决
            self._set_state("已排除旧战斗对象 · 等待会动的 BM", AMBER)
        elif "frames frozen" in s:
            # 0.4.0：帧号停住 = 这一场打完了；下一场 update 会自动送来新对象
            self._set_state("本场已结束 · 等下一场（hook 常驻）", AMBER)
        elif "BM captured" in s or "READY (poll)" in s or "LOADED." in s:
            self._set_state("采集中 · 已被动监听", GREEN)
        elif "auto-stop reached" in s or "debug time limit reached" in s or s.startswith("stopping..."):
            self._set_state("正在优雅停止", AMBER)
        elif "SAFE TO CLOSE" in s or s.startswith("done."):
            self._set_state("已安全结束", GREEN)
        elif ("[FATAL" in s[:8] or "[ERROR" in s[:8] or "AGENT ERROR" in s):
            # 0.3.9：必须看行首标签。HINT 行里也有 "check [ERROR] lines above"
            # 这种文字，按子串匹配会把「等待进战斗」的正常状态误判成出错。
            self._set_state("出错（见日志）", RED)
        # 0.3.9：致命/关键行永远可见（不受「防刷屏冻结」影响），
        # 否则启动失败时日志区一片空白 —— 用户看到的就是「点了没反应」。
        force = ("[FATAL" in s[:8] or "[ERROR" in s[:8] or "[crash" in s[:8]
                 or "AGENT ERROR" in s
                 or s.startswith(">>>") or s.startswith("<<<") or s.startswith("[准备]"))
        self._append_log(line, force_scroll=force)

    def _on_sample(self, s):
        k = s.get("kind")
        now = time.time()
        self.last_sample_at = now
        if k in self.rate:
            d = self.rate[k]
            d.append(now)
            while d and now - d[0] > 1.0:
                d.popleft()
        f = s.get("frame")
        if k == "render" and isinstance(f, int):
            self.dec = f
            self.var_dec.set(str(f))
        elif k == "logic":
            if isinstance(f, int):
                self.act = f
                self.var_act.set(str(f))
            r = s.get("rest")
            if isinstance(r, (int, float)):
                self.rest = float(r)
                self.var_rest.set("%.3f" % self.rest)
        if self.dec is not None and self.act is not None:
            self.var_delta.set("%+d" % (self.dec - self.act))
        # 0.3.4：host 侧派生好的逻辑帧换算结果（与 CSV 追加列同源，可追溯）
        for key, var in (("l_render", self.var_lrender), ("l_dll", self.var_ldll),
                         ("delta0", self.var_delta0)):
            v = s.get(key)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                var.set(str(int(v)))
        g = s.get("gap")
        if isinstance(g, (int, float)) and not isinstance(g, bool):
            self.var_gap.set("%+d" % int(g))
        if s.get("seq") is not None:
            self.var_seq.set(str(s["seq"]))
        if s.get("bm"):
            self.var_bm.set(str(s["bm"]))
        if self.log_frozen:
            self._unfreeze_log("帧计数恢复推进")

    def _tick(self):
        now = time.time()
        if self.running and self.started_at:
            el = now - self.started_at
            self.var_clock.set("已运行 %5.1fs  ·  持续采集（手动停止）" % el)
            idle = self.last_sample_at is None or (now - self.last_sample_at > 3.0)
            # 0.3.9：只有在「已经采到过样本」之后才允许冻结日志滚动。
            # 一次样本都没有时（启动失败/服务未起）必须让错误照常显示。
            idle = idle and self.last_sample_at is not None
            if idle and self.var_freeze_scroll.get():
                if not self.log_frozen:
                    self.log_frozen = True
                    self.var_freeze.set("⏸ 帧计数冻结（暂停/演出/切后台）· 数值与滚动位置保持")
            elif self.log_frozen:
                self._unfreeze_log("恢复自动滚屏")
        else:
            self.var_clock.set("")
        self.var_rrate.set(str(len(self.rate["render"])))
        self.var_lrate.set(str(len(self.rate["logic"])))
        self.after(250, self._tick)


if __name__ == "__main__":
    sys.excepthook = _excepthook
    ProbeUI().mainloop()
