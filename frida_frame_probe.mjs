/*
 * frida_frame_probe.mjs — 最小 Frida 帧验证工具（host 启动器）
 *
 * 运行：  <node.exe> frida_frame_probe.mjs [--config x.json] [--port 1234]
 *         [--pid 1234] [--package com.xxx] [--serial emulator-5554]
 *         [--mode attach|spawn] [--no-forward] [--seconds N] [--selftest]
 *
 * 依赖：复用 pcrtool 自带 node / frida 模块 / adb，无需额外安装。
 * 只做：adb connect + forward（可选）、addRemoteDevice、attach/spawn、
 *       注入配置、接收 send 消息、打印对齐日志、落 CSV。
 * 不做：自动判定帧是否正确、自动对齐、自动改偏移、写游戏内存、点按。
 *
 * v3.3 UI 模式（可选，默认关闭）：
 *   --ui-json 时每条样本额外输出一行 "PROBE_UI|{...json...}" 到 stdout，
 *   不受 console_every 屏幕抽样影响（全量、不写 probe_run.log、不改采集逻辑）；
 *   stdin 为管道时监听一行 q / stop 请求优雅停止（供 frida_frame_probe_ui.py 调用）。
 *   不加 --ui-json 时行为与 v3.2 完全一致，run_probe.bat 不受影响。
 *
 * v2 安全修复：
 *   - 日志追加保留历次运行、CSV 每次独立带时间戳（不再覆盖成功采样数据）
 *   - attach 前读 /proc/<pid>/stat 校验进程存活，游戏已闪退时给明确中文提示
 *   - 每 500ms 给 agent 发 ping（看门狗存活信号）
 *   - 退出顺序：rpc.stop() 在 agent 内主动 detach 全部 listener → 等待在途
 *     回调 → script.unload() → session.detach()，避免高频 hook 卸载竞态
 *   - CSV 攒批写盘 + console_every 稀释，降低长时间运行时 host 的同步 IO 压力
 *
 * v3.4 逻辑帧换算（反编译三方后套用）+ 去掉 180 秒自动结束：
 *   - 新增派生字段 l_dll / delta0 / l_render / gap（CSV 追加列 + PROBE_UI 全量通道）
 *   - agent 采集逻辑 / 内存偏移 / 旧 CSV 列顺序全部不动
 *   - 默认永不自动结束；只有显式 --seconds N>0 才限时（调试用，UI 不暴露）
 *
 * v3.5 调试模式 + 模拟器 PID 连接：
 *   - UI 通过 --debug on|off 传总闸；off 时【不写 probe_run.log / 不写 CSV】，
 *     采集、屏幕输出、PROBE_UI 全量通道全部照常（只禁落盘）。
 *   - 未传 --debug（原 run_probe.bat）时沿用配置里的 log_enable / csv_enable，
 *     保证原 bat 行为逐字不变。
 *   - UI 连接模拟器后可用 --serial <serial> 覆盖配置里写死的旧地址，
 *     修复「重启模拟器后 PID/端口漂移导致连不上」。
 *
 * ── 反编译结论（2026-11-26，三来源交叉验证）────────────────────────────
 * [1] repoA sdyxxjj123/AutoTimeline、repoB NNagatoYuki/AutoTimeline-1
 *     PCRAutoTimeline/Program.cs、AutoPcr.cs、CalcInject/Injector.cs：
 *       idcode = { 60, 1/60 }  <- AOB 锚点，即 frameRate=60 / dtFixed=1/60
 *       TryGetInfo(hwnd,addr) = RPM(addr-0x44, 16)
 *                            -> (int frameCount@0, float limitTime@8)
 *       getFrame() = frameCount ; getTime() = limitTime
 *       waitFrame(N) = WaitFor(inf => inf.Item1 >= N - frameoff)
 *       setOffset(2,0)：frameoff=2 帧触控延迟；IL 中 frameoff/60 把帧换成秒
 *       CalcInject.Injector：BlackOutTime(秒)->帧 用 dtime=1/60 累加
 *       => 原版【没有】「渲染帧数值 -> 逻辑帧」的公式：帧计数被直接当打轴帧号，
 *          帧/秒换算系数恒为 60，getTime() 只用于判结束 / waitTime。
 *
 * [2] 本地 PCRAutoTimeline.dll（PE/CLI 元数据 + IL 静态反编译）
 *       TryGetInfo = RPM(addr-0xB0, 24)
 *                 -> Item1 = BitConverter.ToInt32(buf,0) ^ 444444   (XOR 渲染帧计数)
 *                 -> Item2 = BitConverter.ToSingle(buf,20)           (剩余时间 restTime)
 *       getFrame() = Item1 ; getTime() = Item2
 *       getLFrame() IL:
 *           ldc.r4 90 ; <TryGetInfo>.Item2 ; sub ; conv.i4 ; ldc.i4.s 60 ; mul ; ret
 *       => getLFrame() = (int)(90 - restTime) * 60   ← 官方「帧读值 -> 逻辑帧」换算
 *          硬编码 90 秒起点、且先取整秒再乘 60，精度只有 60 帧。
 *
 * [3] fix8/render_frame_bridge.py 已把整秒量化修成精确版：
 *       l = round((total - t) / dt) , dt = 1/60
 *     本探针 actFrame = round((startRemainTime - rest)/dtFixed) 与之同口径且更精确
 *     （initRest / dtFixed 取自游戏内存 0x16c / 0x288，不硬编码 90）。
 *
 *     结论：「渲染帧转成逻辑帧」= 靠 60FPS 固定步长锁定 + 换基准，三条并列口径：
 *       L_exact  = actFrame                  = round((initRest - rest)/dtFixed)  [权威]
 *       L_dll    = int(90 - rest) * 60      = 复刻 DLL getLFrame()              [量化对照]
 *       L_render = decFrame - delta0        = 渲染帧减基准差对齐到逻辑帧        [1:1 增量]
 *         delta0 = decFrame0 - actFrame0（首次同时拿到两类样本时自动取基准）
 *         gap    = L_render - actFrame（演出/暂停时 rest 冻结而渲染帧继续走 -> gap 增大）
 *       60FPS 且逻辑未时停时 L_render ≈ L_exact；一旦脱钩只能信 L_exact。
 * v3.6 安全修复（「游戏正在战斗中时点【采集】导致闪退」）：
 *   - 取 bm 改由 agent 的零 inline hook 只读扫描完成（见 frida_frame_probe.js
 *     文件头 v3.6 说明），本 host 不再触发任何「战斗中 patch/revert 每帧热点」。
 *   - adb connect / forward 改为幂等复用：已 device / 已有转发就不动，
 *     避免打断已建立的 frida 连接（pcrtool 或上一次 session）。
 *   - 删除主动 removeRemoteDevice()：该动作会拆除/重连远程设备，可能促使
 *     frida-server 侧 unload/revert 残留 session，属战斗中不该有的扰动。
 *   - spawn 模式在游戏进程已运行时直接拒绝，杜绝启动第二个实例扰动战斗。
 *   - [agent] 行输出 bm_acquire / inline_hooks，便于人工核对「确实零 hook」。
 *
 * v3.7 双现象修复（用户实测复现）：
 *   - adb forward 幂等判据改为只按「本机 tcp:P tcp:P」判断。此前按
 *     SERIAL + 转发串整串匹配，而 adb 的本机端口是全局唯一的：pcrtool 用
 *     16384、本程序用 7555 时会被误判为「无转发」并重新 forward，抢占
 *     1234 导致 pcrtool 的 frida session 断开、unload 时 revert 热点 hook
 *     -> 游戏闪退。现在只要端口已有转发就一律复用（见 run() 内注释）。
 *   - 处理 agent 新增的 probe:bm-change：战斗切换 / bm 重取后重置 conv
 *     的 delta0 / l_render / gap 基准，避免跨战斗把旧基准套到新帧号上。
 *   - agent 侧修复只读扫描的野指针风险与 bm 生命周期（详见 agent 文件头）。
 *
 * v3.8（依据现场 probe_run.log + CSV）：
 *   - 帧号倒退守卫：同一 session 内帧号变小 = 采到了另一具对象（或死对象），
 *     立即重置换算基准并打 [GUARD] 行，不再让 L_render / gap 拿错基准。
 *   - bm-change 时清空帧号守卫历史。
 *   - 停止流程等 agent 的 scanStep 退出（rpc.idle）后再 unload —— 不在
 *     Memory.scanSync 进行中拆运行时。
 *   - attach 失败 / 非主动 detach 时抓设备 crash buffer（判断是本工具的读内存
 *     还是游戏自身崩），并把 pid 重新取一次后重试一次。
 * ────────────────────────────────────────────────────────────────────────
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const AGENT = path.join(HERE, "frida_frame_probe.js");

/* ---------------- 命令行 ---------------- */

function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--no-forward") { o.noForward = true; continue; }
    if (a.startsWith("--")) {
      const k = a.slice(2);
      const v = (i + 1 < argv.length && !argv[i + 1].startsWith("--")) ? argv[++i] : "true";
      o[k] = v;
    }
  }
  return o;
}
const ARGS = parseArgs(process.argv.slice(2));

const cfgPath = path.resolve(ARGS.config || path.join(HERE, "probe_config.json"));
const CFG = JSON.parse(fs.readFileSync(cfgPath, "utf8"));

const D = CFG.device || {};
const T = CFG.target || {};
const C = CFG.capture || {};
const S = CFG.safety || {};

/* 发布包把 device.* 写成相对程序目录的路径，这里统一解析成绝对路径；
 * 开发机上仍可直接写绝对路径，两种布局都兼容。 */
function resolveCfgPath(p) {
  if (!p) return p;
  if (path.isAbsolute(p)) return p;
  const a = path.resolve(HERE, p);
  if (fs.existsSync(a)) return a;
  const b = path.resolve(path.dirname(cfgPath), p);
  if (fs.existsSync(b)) return b;
  return path.resolve(p);
}
const ADB = resolveCfgPath(CFG.device && CFG.device.adb_path);
const FRIDA_MOD = resolveCfgPath(CFG.device && CFG.device.frida_module);

const SERIAL = ARGS.serial || D.serial;
const PORT = Number(ARGS.port || D.frida_port || 1234);
const HOST = D.frida_host || "127.0.0.1";
const PACKAGES = [].concat(ARGS.package || T.package);
if (!PACKAGES.length || PACKAGES.some(p => typeof p !== "string" || !/^[A-Za-z0-9_.]+$/.test(p)))
  throw new Error("target.package 需要包名或非空包名列表");
let PKG = PACKAGES[0];
const PID_OVERRIDE = ARGS.pid ? Number(ARGS.pid) : (T.pid ? Number(T.pid) : null);
const MODE = ARGS.mode || T.mode || "attach";
const AUTO_FORWARD = !ARGS.noForward && D.auto_forward !== false;
const AUTO_CONNECT = D.auto_connect !== false;
const DETACH_WAIT = Math.max(0, Number(S.detach_wait_ms ?? 200));
const PING_MS = Math.max(100, Number(S.heartbeat_ms || 500));
const CAP_MODE = String(C.mode || "poll").toLowerCase();
/* v3.4：彻底去掉 180 秒自动结束。默认永不自动停，采集一直持续到用户按 Q /
 * Ctrl+C / UI 点「停止」。仅当命令行显式给 --seconds N>0 时才限时（保留给
 * 短测与调试，UI 不暴露该参数）。配置里的 capture.auto_seconds 已废弃。 */
const CLI_SECONDS = (ARGS.seconds !== undefined && Number.isFinite(Number(ARGS.seconds)))
  ? Number(ARGS.seconds) : 0;

/* v4.1：初始化阶段的重试节奏（毫秒，索引 0 为首次立即尝试）。
 * 设备侧 frida-server 冷启动、刚被清理重启、或模拟器正忙时，第一次
 * enumerateProcesses 常返回 "Connection closed"。旧实现把它当致命错误
 * 立刻退出 —— 用户看到的就是「战斗前点采集，流程自己停了，进战斗没帧」。
 * 这里最多试 4 次（累计约 3.1s），覆盖冷启动窗口。 */
const RETRY_DELAYS = [0, 400, 900, 1800];
/* 设备侧服务不可用时的专用退出码：UI 据此自动「重新拉起 server + 重开一轮」，
 * 而不是把失败直接甩给用户。 */
const EXIT_SERVER_NOT_READY = 3;

async function withRetry(label, fn, delays) {
  const ds = Array.isArray(delays) ? delays : RETRY_DELAYS;
  let last = null;
  for (let i = 0; i < ds.length; i++) {
    if (ds[i] > 0) { try { await new Promise(r => setTimeout(r, ds[i])); } catch (e) {} }
    try { return await fn(i); }
    catch (e) {
      last = e;
      const msg = String((e && e.message) || e);
      if (i < ds.length - 1) {
        out("[retry ] " + label + " 第 " + (i + 1) + " 次失败：" + msg +
            "  -> " + ds[i + 1] + "ms 后重试");
      } else {
        out("[retry ] " + label + " 连续 " + ds.length + " 次失败：" + msg);
      }
    }
  }
  throw last;
}

/* 逻辑帧换算参数（反编译结论见文件头）。CONV_FPS 用于 dt_fixed 归一显示，
 * CONV_DLL_TOTAL 复刻 DLL getLFrame() 中硬编码的 90 秒起点。 */
const CONV = CFG.conversion || {};
const CONV_ENABLE = CONV.enable !== false;
const CONV_FPS = Number(CONV.fps || 60) || 60;
const CONV_DLL_TOTAL = Number(CONV.dll_total_seconds ?? 90);
/* v3.3：UI 模式下输出全量机器可读样本行（屏幕抽样不影响它）。 */
const UI_JSON = ARGS["ui-json"] !== undefined &&
                !/^(false|0|off|no)$/i.test(String(ARGS["ui-json"]));

/* v3.5 调试模式总闸。UI 传 --debug on|off；off = 不落盘任何日志/CSV。
 * 未指定时 DEBUG_MODE=true -> 完全沿用配置（原 run_probe.bat 行为不变）。
 * 调试开关只控制【落盘】：采集、屏幕输出、PROBE_UI 通道始终照常。 */
const DEBUG_ARG = ARGS.debug;
const DEBUG_MODE = (DEBUG_ARG === undefined)
  ? true
  : !/^(false|0|off|no|disabled)$/i.test(String(DEBUG_ARG));
const LOG_ENABLE = DEBUG_MODE && C.log_enable !== false;
const CSV_ENABLE = DEBUG_MODE && C.csv_enable !== false;

/* 发布版（--release）：隐藏纯诊断/测试阶段的启动横幅与每秒速率行，
 * 只保留状态与必要信息；UI 状态机依赖的关键字全部保留。
 * 不带 --release（原 run_probe.bat）时输出逐字不变。 */
const RELEASE = ARGS.release !== undefined &&
                !/^(false|0|off|no|disabled)$/i.test(String(ARGS.release));

function stamp() {
  const d = new Date();
  const p = (n, w = 2) => String(n).padStart(w, "0");
  return d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "_" +
         p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds()) + "_" + p(d.getMilliseconds(), 3);
}

/* ---------------- 输出（追加落盘，保留历次运行以便崩溃后追溯） ---------------- */

let logFd = null;
const LOG_PATH = path.resolve(HERE, C.log_path || "probe_run.log");
if (LOG_ENABLE) {
  try { logFd = fs.openSync(LOG_PATH, C.log_mode === "overwrite" ? "w" : "a"); } catch (e) { logFd = null; }
}
function writeLog(s) {
  if (logFd === null) return;
  try { fs.writeSync(logFd, s + "\r\n"); } catch (e) {}
}
/* 控制台被直接关掉 / 管道断裂时 stdout.write 会抛 EPIPE，
 * 原实现会让整个进程在回调里静默崩溃且不写日志。写屏失败不应影响采集与落盘。 */
function out(s) { try { process.stdout.write(s + "\n"); } catch (e) {} writeLog(s); }
function err(s) { try { process.stderr.write(s + "\n"); } catch (e) {} writeLog("[stderr] " + s); }

function closeLog() {
  if (logFd !== null) { try { fs.closeSync(logFd); } catch (e) {} logFd = null; }
}

/* v3.1：全局异常兜底。
 * run() 的 .catch 只覆盖 Promise 链；异步回调（message.connect / setInterval /
 * stdin data / rpc 回调）里抛出的异常会变成 uncaughtException，只打到控制台、
 * 不进 probe_run.log —— 这正是「屏幕上报错，日志里找不到」的原因。
 * 这里统一落盘，并尽量走已有的优雅摘钩流程，避免残留 Frida session。 */
let globalStop = null;
function logCrash(tag, e) {
  const msg = e && e.stack ? e.stack : String(e);
  /* 异常也可能发生在 closeLog() 之后（例如 stop() 收尾期间），此时重新追加打开，
   * 保证「屏幕上报了错、日志里能查到」在任何时刻都成立。 */
  if (logFd === null && LOG_ENABLE) {
    try { logFd = fs.openSync(LOG_PATH, "a"); } catch (e2) {}
  }
  err("[FATAL ] " + tag + ": " + msg);
  err(" Run log: " + (LOG_ENABLE ? LOG_PATH : "(disabled: debug mode OFF)"));
  if (globalStop) { try { Promise.resolve(globalStop(1)).catch(() => {}); } catch (e2) {} }
  else { flushCsv(); closeLog(); try { process.exit(1); } catch (e2) {} }
}
process.on("uncaughtException", (e) => logCrash("uncaughtException", e));
process.on("unhandledRejection", (e) => logCrash("unhandledRejection", e));

if (!RELEASE) {
out("================================================================");
out(" RUN " + new Date().toLocaleString("zh-CN") + "   log_mode=" + (C.log_mode || "append"));
out(" frida_frame_probe  |  minimal render/logic frame verification");
out(" MODE=NO-AUTO-JUDGEMENT  (raw samples only, human compares)");
out("================================================================");
out(" config   : " + cfgPath);
out(" agent    : " + AGENT);
out(" host pid : " + process.pid + "  (for diagnostics / forced-kill tests)");
out(" runlog   : " + (LOG_ENABLE ? LOG_PATH : "(disabled: debug mode OFF)"));
out(" device   : " + HOST + ":" + PORT + "  serial=" + SERIAL);
out(" target   : mode=" + MODE + " pkg=" + PKG + " pid=" + (PID_OVERRIDE ?? "(auto)") + " module=" + T.module);
out(" hooks    : " + Object.keys(CFG.hooks || {}).filter(k => CFG.hooks[k].enable).join(", "));
out(" capture  : mode=" + CAP_MODE + " poll_ms=" + (C.poll_ms || 5) +
    " auto_stop=OFF (manual Q / Ctrl+C / UI stop)" +
    (CLI_SECONDS > 0 ? "  cli_limit=" + CLI_SECONDS + "s" : ""));
out(" debug    : " + (DEBUG_MODE ? "ON" : "OFF") +
    "  runlog=" + (LOG_ENABLE ? "save" : "off") +
    " csv=" + (CSV_ENABLE ? "save" : "off") +
    (DEBUG_ARG === undefined ? "  (from config; --debug not given)" : "  (--debug override)"));
if (!DEBUG_MODE) {
  out("           debug mode OFF -> no probe_run.log / no CSV this run; capture still runs.");
}
out(" safety   : map_check=" + (S.map_check !== false) + " heartbeat=" + (S.heartbeat !== false) +
    " ping_ms=" + PING_MS + " detach_wait_ms=" + DETACH_WAIT);
out(" SAFETY   : " + (CAP_MODE === "poll"
    ? "HOOK-FREE capture (no long-lived inline hook) -> closing the window is safe"
    : "LEGACY hook mode: two long-lived inline hooks -> MUST stop with Q / Ctrl+C, NEVER click X"));
out(" NOTE     : NO auto-stop. This run continues until YOU stop it (Q / Ctrl+C / UI 停止).");
out("           Wait for 'done.' / 'SAFE TO CLOSE THIS WINDOW NOW' before closing the window.");
out("           If pcrtool is running, close its frida session or reuse the same port.");
out("           t_dev_ms = Android 设备时钟, t_host_ms = 本机 PC 时钟；两者不同源，");
out("           不可相减当作传输延迟。判断停滞只看各自域内的 dt_ms / 帧号是否推进。");
out("----------------------------------------------------------------");
} else {
  /* 发布版精简横幅：只保留必要状态，不打印测试/诊断阶段文字。 */
  out("================================================================");
  out(" Frida 帧探针  |  渲染帧 / 逻辑帧实时显示");
  out("----------------------------------------------------------------");
  out(" device   : " + HOST + ":" + PORT + "  serial=" + SERIAL);
  out(" target   : " + PKG + "   module=" + T.module + "   capture=" + CAP_MODE);
  out(" debug    : " + (DEBUG_MODE ? "ON  保存日志/CSV" : "OFF  不保存日志/CSV"));
  out(" 采集中不会自动结束；点【停止】或关闭窗口即可安全收尾。");
  out(" 取址方式：与 pcrtool 同源 —— 两个被动 Interceptor 从【正在执行的对象】取 bm");
  out("           （il2cpp+0x4985242 的 arg0 / il2cpp+0x4bc1fce 的 this+0x160）。");
  out(" 全程不扫描内存、不写游戏内存、不改战斗逻辑；hook 只读参数，热路径仅指针比较。");
  out("----------------------------------------------------------------");
}

/* ---------------- CSV（每次运行独立文件 + 攒批写盘） ---------------- */

let csvFd = null;
let CSV_PATH = null;
/* v3.4：末尾追加 4 列逻辑帧换算结果（旧列顺序逐字不变，便于与历史 CSV 对比）。
 * l_dll    = int(90 - rest)*60        复刻 DLL getLFrame()（整秒量化对照）
 * delta0   = decFrame0 - actFrame0    渲染帧->逻辑帧的基准差（首次成对样本自动取）
 * l_render = decFrame - delta0        渲染帧对齐后的逻辑帧
 * gap      = l_render - actFrame      漂移；演出/暂停时会变大 */
const CSV_COLS = [
  "seq", "kind", "label", "n",
  "t_dev_ms", "t_rel_ms", "dt_ms", "frame", "d_frame",
  "raw_a", "raw_b", "rest", "init_rest", "dt_fixed",
  "bm", "hook", "err", "t_host_ms",
  "l_dll", "delta0", "l_render", "gap"
];
const CSV_BATCH = 50;
let csvBuf = [];

if (CSV_ENABLE) {
  const base = C.csv_path || "frame_probe_log.csv";
  if (C.csv_unique === false) {
    CSV_PATH = path.resolve(HERE, base);
  } else {
    const s = stamp();
    let k = 2;
    let candidate = path.resolve(HERE, base.replace(/\.csv$/i, "") + "_" + s + ".csv");
    while (fs.existsSync(candidate)) {   /* 同一毫秒内多次运行也不会互相覆盖 */
      candidate = path.resolve(HERE, base.replace(/\.csv$/i, "") + "_" + s + "_" + k + ".csv");
      k++;
    }
    CSV_PATH = candidate;
  }
  csvFd = fs.openSync(CSV_PATH, "w");
  fs.writeSync(csvFd, "\uFEFF" + CSV_COLS.join(",") + "\r\n");
  out(" csv      : " + CSV_PATH);
  out("----------------------------------------------------------------");
} else {
  /* 调试模式关闭：不输出 "csv      :" 行，否则父进程 UI 会把不存在的
   * 路径当成 CSV 状态显示。发布版由 UI 状态栏显示该信息，不再重复打印。 */
  if (!RELEASE) {
    out("[info  ] CSV/log disabled (" +
        (DEBUG_MODE ? "log_enable/csv_enable=false in config" : "debug mode OFF") +
        "). No files written this run.");
    out("----------------------------------------------------------------");
  }
}

function flushCsv() {
  if (csvFd === null || csvBuf.length === 0) return;
  try { fs.writeSync(csvFd, csvBuf.join("\r\n") + "\r\n"); } catch (e) {}
  csvBuf = [];
}

function csvRow(s) {
  if (csvFd === null) return;
  const rec = Object.assign({}, s, { t_host_ms: Date.now() });
  const line = CSV_COLS.map(k => {
    let v = rec[k];
    if (v === undefined || v === null) v = "";
    if (typeof v === "number" && !Number.isFinite(v)) v = "";
    let t = String(v);
    if (/[",\r\n]/.test(t)) t = '"' + t.replace(/"/g, '""') + '"';
    return t;
  }).join(",");
  csvBuf.push(line);
  if (csvBuf.length >= CSV_BATCH) flushCsv();
}

/* ---------------- 行格式（固定列宽，便于人工比对） ---------------- */

function pad(v, w) { return String(v == null ? "-" : v).padStart(w); }
function f1(v) {
  if (v == null) return "     -";
  const s = Number(v).toFixed(1);
  return (v >= 0 ? "+" + s : s).padStart(7);
}
function fInt(v) {
  if (v == null) return "    -";
  return (v >= 0 ? "+" + v : String(v)).padStart(6);
}

function rawText(s) {
  if (s.err) return "ERR=" + s.err;
  if (s.raw_a !== undefined || s.raw_b !== undefined) {
    return "raw_a=" + pad(s.raw_a, 12) + " raw_b=" + pad(s.raw_b, 12) +
           " xor=" + pad(s.frame, 10) + " bm=" + (s.bm || "-");
  }
  if (s.rest !== undefined) {
    return "rest=" + pad(Number(s.rest).toFixed(5), 12) +
           " init=" + pad(Number(s.init_rest).toFixed(5), 12) +
           " dtf=" + pad(Number(s.dt_fixed).toFixed(7), 11) +
           " bm=" + (s.bm || "-");
  }
  return "counter-only bm=" + (s.bm || "-");
}

function printSample(s) {
  /* v3.2：两类帧的 frame 是【不同计数器、不同基数】，混在同一列极易被误读成
   * 「帧号倒退」。这里给每行加一个不会被终端左裁切弄丢的单字母类别标记，
   * 并把 frame 列直接写出来源名，避免把 LOGIC 的 activeFrame 当成 RENDER 的 decFrame。
   * CSV 列名 / 采集逻辑完全不变，仅屏幕显示。 */
  const isRender = (s.kind === "render");
  const tag = isRender ? "R" : "L";
  const src = isRender ? "decFrame" : "actFrame";
  /* v3.4：把「渲染帧换算出的逻辑帧」直接印在同一行，人工核对时不必开 CSV。 */
  let cv = "";
  if (s.l_render !== null && s.l_render !== undefined) {
    cv = " | L_render=" + pad(s.l_render, 9) + " gap=" + fInt(s.gap) +
         (s.l_dll !== null && s.l_dll !== undefined ? " L_dll=" + pad(s.l_dll, 8) : "");
  }
  const line =
    "[" + String(s.label || s.kind).padEnd(6) + "]" +
    " " + tag +
    " seq=" + pad(s.seq, 8) +
    " n=" + pad(s.n, 6) +
    " t=" + pad(s.t_rel_ms, 8) + "ms" +
    " dt=" + f1(s.dt_ms) + "ms" +
    " " + src + "=" + pad(s.frame, 9) +
    " df=" + fInt(s.d_frame) +
    " | " + rawText(s) + cv;
  out(line);
}

/* ---------------- v3.8 崩溃取证 ----------------
 * 闪退到底是「我们读内存」还是「游戏自己崩」，只有设备侧记录能回答。
 * 这里抓 crash buffer 尾巴（root 机才有 tombstone，不强求），只打印不改状态。 */
function crashForensics(when) {
  if (!ADB) return;
  try {
    const r = spawnSync(ADB, ["-s", SERIAL, "shell", "logcat -d -b crash -t 40"],
                        { encoding: "utf8", timeout: 8000 });
    /* 注意：adbText 是 run() 内的局部函数，这里不能引用（会 ReferenceError，
     * 而且只在崩溃路径触发 —— 正好是最需要它的时候）。就地展开。 */
    const t = String((r.stdout || "") + " " + (r.stderr || "")).trim();
    if (!t || /device .*not found|cannot connect|no devices|offline/i.test(t)) {
      out("[crash ] " + when + ": device crash buffer empty " +
          "(多为 LMK 杀进程或已被清空；有 root 时可查 /data/tombstones)");
      return;
    }
    out("[crash ] " + when + ": device crash buffer tail —— 据此判断是工具读内存还是游戏自身崩");
    const lines = t.split(/\r?\n/).filter(x => x.trim()).slice(-20);
    for (const ln of lines) out("[crash ]   " + ln);
  } catch (e) {
    out("[crash ] forensics unavailable: " + e.message);
  }
}

/* ---------------- 统计（仅计数，不做判定） ---------------- */

let total = 0;
const rate = { render: 0, logic: 0 };
let rateTimer = null;

/* v3.1 空窗诊断：区分「游戏暂停/演出/切后台导致帧号不推进」与「采集链路断了」。
 * 只记录事实（时长、agent 状态、帧号是否推进），不做自动判定。 */
let lastSampleAt = Date.now();
let runStartedAt = Date.now();
let gapCount = 0;
let maxGapSec = 0;
let lastGapReportAt = 0;
let gapActive = false;        /* v3.2：当前是否处于「同一段连续空窗」 */
let gapTimer = null;

/* ---------------- v3.4 逻辑帧换算（纯派生，不回写 agent / 不改原始帧号） ----------------
 * 依据见文件头反编译结论。三条并列口径：
 *   L_exact  = actFrame  = round((initRest - rest)/dtFixed)          [权威，agent 已算]
 *   L_dll    = int(90 - rest) * 60                                  [复刻 DLL getLFrame]
 *   L_render = decFrame - delta0 , delta0 = decFrame0 - actFrame0    [渲染帧对齐]
 *   gap      = L_render - actFrame                                   [漂移]
 * 与 fix8/render_frame_monitor.py 的 delta0 / aligned_r / gap 同口径。
 */
const conv = {
  dec: null, act: null, rest: null,
  delta0: null, l_render: null, l_dll: null, gap: null
};

/* v3.8 帧号倒退守卫：同一 session 内每类帧号必须单调递增（活对象只会涨）。
 * 一旦倒退，说明采到的不是刚那具对象（换场 / 死对象被复用），旧基准必须作废，
 * 否则 L_render = dec - delta0 会整体偏移，看起来就是「帧数对不上」。 */
const frameGuard = { render: null, logic: null };

function resetFrameGuard() {
  frameGuard.render = null;
  frameGuard.logic = null;
}

function checkFrameGuard(s) {
  const k = s.kind;
  const f = s.frame;
  if (typeof f !== "number" || !Number.isFinite(f) || f < 0) return;
  const prev = frameGuard[k];
  frameGuard[k] = f;
  if (prev === null || f >= prev) return;
  out("[GUARD ] " + k + " frame went BACKWARDS " + prev + " -> " + f +
      "  (another bm / stale object). Baseline reset; L_render/gap for this step unused.");
  conv.dec = conv.act = conv.rest = null;
  conv.delta0 = conv.l_render = conv.l_dll = conv.gap = null;
}

function applyConversion(s) {
  if (!CONV_ENABLE) return s;
  const f = s.frame;
  if (s.kind === "render" && Number.isFinite(f) && f >= 0) conv.dec = f;
  if (s.kind === "logic") {
    if (Number.isFinite(f) && f >= 0) conv.act = f;
    if (typeof s.rest === "number" && Number.isFinite(s.rest)) conv.rest = s.rest;
    /* DLL getLFrame() 的 IL：ldc.r4 90; getTime(); sub; conv.i4; ldc.i4.s 60; mul
     * 注意 conv.i4 在减法之后、乘法之前 —— 先取整秒再乘 60，精度只有 60 帧。 */
    if (conv.rest !== null) conv.l_dll = Math.trunc(CONV_DLL_TOTAL - conv.rest) * CONV_FPS;
  }
  /* 首次同时拿到两类帧号 -> 自动取基准差（等价于显示器里手动「设为基准」）。 */
  if (conv.delta0 === null && conv.dec !== null && conv.act !== null) {
    conv.delta0 = conv.dec - conv.act;
    out("[conv  ] delta0 = decFrame0 - actFrame0 = " + conv.dec + " - " + conv.act +
        " = " + conv.delta0 + "   -> L_render = decFrame - delta0");
  }
  if (s.kind === "render" && Number.isFinite(f) && f >= 0 && conv.delta0 !== null) {
    conv.l_render = f - conv.delta0;
  }
  /* gap 两类样本都刷新，避免 1:1 交替时 lag 一条 */
  if (conv.l_render !== null && conv.act !== null) conv.gap = conv.l_render - conv.act;

  s.l_dll = conv.l_dll;
  s.delta0 = conv.delta0;
  s.l_render = conv.l_render;
  s.gap = conv.gap;
  return s;
}

function handleSample(s) {
  total += 1;
  lastSampleAt = Date.now();
  checkFrameGuard(s);          /* v3.8：先防倒退，再算派生量 */
  applyConversion(s);          /* v3.4：先派生换算字段，CSV 与 PROBE_UI 同时受益 */
  csvRow(s);
  if (rate[s.kind] === undefined) rate[s.kind] = 0;
  rate[s.kind] += 1;
  const every = Number(C.console_every || 1);
  /* v3.2：按「该类自身的 n」抽样，不再按全局 total。
   * 两类 1:1 交替时 total%10 会恒定落在同一类（偶数 seq 全是 LOGIC），
   * 屏幕上看起来像 RENDER 突然消失 —— 那只是抽样假象，CSV 始终是全量。 */
  if (every <= 1 || Number(s.n) % every === 0) printSample(s);
  if (UI_JSON) {
    /* 全量样本通道：仅 stdout，不进 probe_run.log；父进程 UI 逐行解析。 */
    try { process.stdout.write("PROBE_UI|" + JSON.stringify(s) + "\n"); } catch (e) {}
  }
}

function startRateTimer() {
  /* 发布版不每秒打印 [RATE] 行（UI 已有 RENDER/LOGIC /s 面板），减少无关输出。 */
  if (RELEASE || C.rate_line === false || rateTimer !== null) return;
  rateTimer = setInterval(() => {
    const parts = Object.keys(rate).map(k => k + "=" + rate[k] + "/s");
    out("[RATE  ] window~1s  " + parts.join("  ") + "   (raw counts only, no judgement)");
    Object.keys(rate).forEach(k => { rate[k] = 0; });
  }, 1000);
}

/* 无设备自检：只验证行格式 / CSV / 错误标注，不连接 frida、不判定帧正确性 */
if (ARGS.selftest) {
  out("----------------------------------------------------------------");
  out(" SELFTEST: synthetic samples, no frida / no device required");
  const base = Date.now();
  const demo = [];
  for (let i = 1; i <= 3; i++) {
    const f = 4566 + i;
    demo.push({
      seq: i * 2 - 1, kind: "render", label: "RENDER", n: i,
      t_dev_ms: base + i * 16, t_rel_ms: i * 16, dt_ms: i === 1 ? null : 16.7,
      frame: f, d_frame: i === 1 ? null : 1,
      raw_a: 444444, raw_b: 444444 ^ f,
      bm: "0x7f00001000", hook: "module+0x4985242", err: null
    });
    const lf = 4560 + i;
    demo.push({
      seq: i * 2, kind: "logic", label: "LOGIC", n: i,
      t_dev_ms: base + i * 16 + 2, t_rel_ms: i * 16 + 2, dt_ms: i === 1 ? null : 16.6,
      frame: lf, d_frame: i === 1 ? null : 1,
      rest: 90.0 - lf / 60, init_rest: 90.0, dt_fixed: 1 / 60,
      bm: "0x7f00001000", hook: "module+0x4bc1fce", err: null
    });
  }
  demo.push({
    seq: 7, kind: "render", label: "RENDER", n: 4,
    t_dev_ms: base + 70, t_rel_ms: 70, dt_ms: 16.7,
    frame: null, d_frame: null, bm: null,
    hook: "module+0x4985242", err: "bm_null"
  });
  for (const s of demo) handleSample(s);
  out("----------------------------------------------------------------");
  out(" SELFTEST done, samples=" + demo.length + " (check alignment / CSV above)");
  /* v4.1：重试器自检（纯逻辑，不连设备）。用例对应现场故障：
   * 第一次 enumerateProcesses 拿到 Connection closed，旧实现立刻退出。 */
  let okRetry = true;
  let c1 = 0;
  const r1 = await withRetry("st-transient", () => {
    c1 += 1;
    if (c1 < 3) throw new Error("Connection closed");
    return "ok" + c1;
  }, [0, 1, 1, 1]);
  out(" SELFTEST retry: 瞬断 2 次后成功 -> " + r1 + " (calls=" + c1 + ")");
  okRetry = okRetry && r1 === "ok3" && c1 === 3;

  let c2 = 0, msg2 = null;
  try {
    await withRetry("st-dead", () => { c2 += 1; throw new Error("always closed"); }, [0, 1]);
  } catch (e) { msg2 = e.message; }
  out(" SELFTEST retry: 始终失败 -> 抛错 '" + msg2 + "' (calls=" + c2 + ")");
  okRetry = okRetry && msg2 === "always closed" && c2 === 2;
  out(" SELFTEST retry: " + (okRetry ? "PASS" : "FAIL"));
  if (rateTimer) clearInterval(rateTimer);
  flushCsv();
  if (csvFd !== null) { try { fs.closeSync(csvFd); } catch (e) {} csvFd = null; }
  closeLog();
  process.exit(okRetry ? 0 : 1);
}

/* ---------------- Frida 连接 ---------------- */

async function run() {
  runStartedAt = Date.now();
  lastSampleAt = Date.now();
  /* 1) adb 可达性 + forward（只读连接，不 push / 不 root / 不启动 server） */
  const adbText = (r) => ((r.stdout || "") + " " + (r.stderr || "")).trim();
  const adbDevices = () => {
    if (!ADB) return "(adb_path not configured)";
    const r = spawnSync(ADB, ["devices", "-l"], { encoding: "utf8", timeout: 15000 });
    return adbText(r) || "(no output)";
  };
  const bailAdb = (stage, r) => {
    out("[adb   ] " + stage + " FAILED for serial='" + SERIAL + "'");
    out("[adb   ] available devices (copy one serial into device.serial / --serial):");
    adbDevices().split(/\r?\n/).forEach(l => out("         " + l));
    throw new Error("ADB " + stage + " failed: " + adbText(r) +
      "  -> set device.serial to an online device from the list above");
  };

  if (AUTO_CONNECT && ADB) {
    /* v3.6：已在线就不动。战斗中重复 adb connect 可能扰动 adb 连接，
     * 进而打断已建立的 frida session —— 一律先 get-state 复用。 */
    const pre = spawnSync(ADB, ["-s", SERIAL, "get-state"],
                          { encoding: "utf8", timeout: 8000 });
    const st = adbText(pre).trim();
    if (pre.status === 0 && st === "device") {
      out("[adb   ] get-state " + SERIAL + " -> device (already online, skip connect)");
    } else {
      const r = spawnSync(ADB, ["connect", SERIAL], { encoding: "utf8", timeout: 15000 });
      const t = adbText(r);
      out("[adb   ] connect " + SERIAL + " -> " + (t || "rc=" + r.status));
      if (r.status !== 0 || /cannot resolve|unable to connect|failed to connect|no such host|refused|not found/i.test(t)) {
        bailAdb("connect", r);
      }
    }
  }
  if (AUTO_FORWARD && ADB) {
    /* v3.7 关键修复（现象 A 的连接阶段根因）：
     * adb forward 的【本机 TCP 端口是全局唯一】的，--list 里每条记录的第 1
     * 列只是它绑定的 device serial，不是端口归属。v3.6 用
     *   SERIAL + " tcp:P tcp:P" 整串精确匹配
     * 判断「是否已存在」，当 pcrtool 用另一个 serial（同一台 MuMu 12 的
     * 16384，而本程序用 7555）建好 1234 转发时，检查会误判为「不存在」并
     * 重新执行 adb forward tcp:1234 tcp:1234 —— 该命令会抢占/重置本机 1234
     * 转发，pcrtool 的 frida TCP session 随即断开，frida-server unload 时
     * revert 它挂在每帧热点上的 inline hook -> 游戏进程被干净终止。
     * 这就是「游戏运行一段时间后（pcrtool 早已注入）战斗中点采集闪退」。
     * 修复：只按 "tcp:P tcp:P" 判断；本机该端口已有转发就一律复用，绝不动。 */
    const pair = "tcp:" + PORT + " tcp:" + PORT;
    const lst = spawnSync(ADB, ["forward", "--list"],
                          { encoding: "utf8", timeout: 10000 });
    const rows = adbText(lst).split(/\r?\n/)
      .map(l => l.trim().replace(/\s+/g, " ")).filter(Boolean);
    const hit = rows.find(l => l.indexOf(pair) >= 0);
    if (hit) {
      out("[adb   ] forward " + pair + " already present -> reuse (NO replace, keeps pcrtool session). owner: " + hit);
    } else {
      const r = spawnSync(ADB,
        ["-s", SERIAL, "forward", "tcp:" + PORT, "tcp:" + PORT],
        { encoding: "utf8", timeout: 15000 });
      const t = adbText(r);
      out("[adb   ] forward " + pair + " -> " + (t || "rc=" + r.status));
      if (r.status !== 0 || /not found|offline|cannot|error/i.test(t)) bailAdb("forward", r);
    }
  } else {
    out("[adb   ] forward skipped (expects an existing one)");
  }

  /* 2) 动态加载 node-frida（绝对路径，复用 pcrtool 的 node_modules） */
  const fm = FRIDA_MOD;
  let fmod;
  try {
    fmod = await import(pathToFileURL(path.join(fm, "build/src/frida.js")).href);
  } catch (e) {
    fmod = await import(fm);
  }
  const getDeviceManager = fmod.getDeviceManager || (fmod.default && fmod.default.getDeviceManager);
  if (typeof getDeviceManager !== "function") throw new Error("getDeviceManager not found in frida module: " + fm);

  const mgr = getDeviceManager();
  const address = HOST + ":" + PORT;
  /* v3.6：不再主动 removeRemoteDevice(). 该动作会拆除/重连远程设备，
   * 若其上仍挂着上一次或 pcrtool 的 session，可能促使 frida-server 侧
   * unload/revert。战斗中启动采集时，这类非必要扰动一律去掉。 */
  let dev;
  try {
    dev = await withRetry("addRemoteDevice(" + address + ")", () => mgr.addRemoteDevice(address));
  } catch (e) {
    const err2 = new Error("addRemoteDevice(" + address + ") failed: " + e.message +
      "  | check: adb devices / frida-server on device / port " + PORT + " / forward");
    err2.code = "SERVER_NOT_READY";
    throw err2;
  }
  let procs;
  try {
    /* v4.1：冷启动/刚重启的 server 第一次常给 "Connection closed"，
     * 旧实现一次就放弃 -> 整个采集流程在「战斗前点采集」时直接结束。
     * 现在退避重试 4 次（0/400/900/1800ms），仍失败才判服务不可用。 */
    procs = await withRetry("enumerateProcesses", () => dev.enumerateProcesses());
  } catch (e) {
    const err2 = new Error("enumerateProcesses failed（已重试 " + RETRY_DELAYS.length + " 次）: " +
      e.message + "  | 设备侧 frida-server 未运行 / 端口 " + PORT + " 没有 LISTEN / 残留假死实例" +
      "  （UI 会自动清理并重开一轮；CLI 版先启动 huabanxie-base）");
    err2.code = "SERVER_NOT_READY";
    throw err2;
  }
  out("[frida ] remote device OK @ " + address + ", processes=" + procs.length);

  /* 3) 定位目标进程。pidof 是权威值；为空即判定游戏未运行/已闪退，不再回退枚举
   * （Frida 枚举会把主进程显示成「公主连结」、把 :pushservice 显示成包名，
   *   回退曾误选纯 Java 推送进程导致 "module not loaded" 假故障）。 */
  const adbPidof = (name = PKG) => {
    if (!ADB) return null;
    const r = spawnSync(ADB, ["-s", SERIAL, "shell", "pidof", name],
      { encoding: "utf8", timeout: 15000 });
    const m = (r.stdout || "").trim().match(/^\s*(\d+)/);
    return m ? Number(m[1]) : null;
  };

  /* attach 前校验进程状态，避免 attach 到僵尸进程时报晦涩的
   * "Unable to write to process memory: No such process" */
  const procState = (pid) => {
    if (!ADB) return { ok: true, st: "?", note: "(no adb, skipped)" };
    const r = spawnSync(ADB, ["-s", SERIAL, "shell", "cat", "/proc/" + pid + "/stat"],
      { encoding: "utf8", timeout: 10000 });
    const t = (r.stdout || "").trim();
    if (!t) return { ok: false, st: "missing", note: "/proc/<pid>/stat 不可读" };
    const m = t.match(/^\d+\s+\([^)]*\)\s+(\S)/);
    const st = m ? m[1] : "?";
    return { ok: st !== "Z" && st !== "X", st, note: "" };
  };

  let pid = PID_OVERRIDE;
  if (!pid && MODE !== "spawn") {
    let fromAdb = null;
    for (const name of PACKAGES) {
      fromAdb = adbPidof(name);
      if (fromAdb) { PKG = name; break; }
    }
    if (!fromAdb) {
      out("[target] adb pidof " + PACKAGES.join(", ") + " -> (空)：游戏主进程未运行 / 已闪退");
      out("----------------------------------------------------------------");
      out("[FATAL ] 未找到游戏主进程，本次工具尚未注入。");
      out("        处理：adb -s " + SERIAL + " shell am force-stop " + PKG);
      out("              然后重新启动游戏；若反复闪退，重启 frida-server 清掉残留 session。");
      out("        若游戏确实在运行而 pidof 不可用，请用 --pid <pid> 强制指定。");
      return 2;
    }
    pid = fromAdb;
    const inFrida = procs.find(p => p.pid === pid);
    out("[target] adb pidof " + PKG + " -> " + pid +
        "   frida name=" + JSON.stringify(inFrida ? inFrida.name : "(not in frida list)"));
    out("[target] note: frida process name can be an app label, NOT the package name; pidof is authoritative");
  } else if (pid) {
    out("[target] using configured/overridden pid=" + pid);
  }

  if (pid) {
    const ps = procState(pid);
    out("[target] /proc/" + pid + "/stat state=" + ps.st + (ps.note ? "  " + ps.note : ""));
    if (!ps.ok) {
      out("----------------------------------------------------------------");
      out("[FATAL ] 游戏主进程 pid=" + pid + " 已死亡或处于僵尸态 (state=" + ps.st + ")。");
      out("        本次工具尚未注入，闪退发生在 attach 之前 —— 与本次运行无关。");
      out("        处理：adb -s " + SERIAL + " shell am force-stop " + PKG + " 后重新启动游戏；");
      out("              若反复闪退，重启 frida-server 清掉残留 session。");
      out("        提示：停止本工具请按 Ctrl+C（不要直接点窗口 X 关闭）。");
      return 2;
    }
    /* v4.0：pcrtool 同款前置检查 —— 进程在 ≠ 游戏就绪。
     * il2cpp 未映射 = 游戏还在启动/加载，这时双方都取不到 BattleManager。
     * 只做提示不阻断（agent 会自己等模块加载）。 */
    if (ADB) {
      const r = spawnSync(ADB, ["-s", SERIAL, "shell", "grep -c " + T.module + " /proc/" + pid + "/maps"],
        { encoding: "utf8", timeout: 10000 });
      const n = Number((r.stdout || "0").trim()) || 0;
      if (n > 0) {
        out("[target] " + T.module + " mapped (" + n + " segments) -> 游戏已就绪，可正常取 BM");
      } else {
        out("[target] " + T.module + " 尚未映射：游戏还在启动/加载中。");
        out("         采集会先进入等待态，等模块加载完再挂 hook（不会报错、不会闪退）。");
      }
    }
  }

  /* 4) attach / spawn */
  /* v3.6：游戏已在运行（很可能正在战斗）时绝不 spawn 第二个实例，
   * 避免启动/抢占扰动当前战斗。发布版默认 mode=attach。 */
  if (MODE === "spawn") {
    const alive = adbPidof();
    if (alive) {
      out("[FATAL ] 检测到游戏进程已在运行 (pid=" + alive + ")，可能正处于战斗中；");
      out("        已拒绝 spawn，避免扰动当前战斗。请使用 mode=attach（发布版默认）。");
      return 2;
    }
  }
  let session;
  if (MODE === "spawn") {
    pid = await dev.spawn([PKG]);
    out("[frida ] spawned pid=" + pid);
    session = await dev.attach(pid);
    await dev.resume(pid);
    out("[frida ] resumed");
  } else {
    try {
      session = await dev.attach(pid);
    } catch (e1) {
      const msg1 = String((e1 && e1.message) || e1);
      if (!/No such process|Unable to write to process memory|not found/i.test(msg1)) throw e1;
      out("[frida ] attach failed: " + msg1);
      out("[frida ] 说明：进程在注入瞬间消失 = 游戏刚闪退。先抓设备崩溃现场，再重取 pid 重试一次。");
      crashForensics("attach failed");
      const p2 = adbPidof();
      if (!p2) {
        out("[FATAL ] 重取 pid 为空：游戏已退出，本次工具未成功注入。");
        out("        处理：adb -s " + SERIAL + " shell am force-stop " + PKG + " 后重启游戏。");
        return 2;
      }
      out("[frida ] retry attach with fresh pid=" + p2);
      pid = p2;
      session = await dev.attach(pid);
    }
  }
  session.detached.connect((reason) => {
    out("[frida ] SESSION DETACHED reason=" + reason +
        "  (expected on manual stop; 'application-requested' is normal here)");
    /* v3.8：不是我们主动停的 = 目标进程没了 / 通道断了，立刻抓崩溃现场。 */
    if (reason && reason !== "application-requested") {
      crashForensics("unexpected detach (" + reason + ")");
    }
  });
  out("[frida ] attached session pid=" + session.pid);

  /* 5) 注入配置 + agent */
  const agentSrc = fs.readFileSync(AGENT, "utf8");
  const src = "globalThis.__PROBE_CONFIG__ = " + JSON.stringify(CFG) + ";\n" + agentSrc;
  const script = await session.createScript(src);

  let gotSample = false;
  script.message.connect((message) => {
    if (message.type === "error") {
      err("[AGENT ERROR] " + (message.description || "") + "\n" + (message.stack || ""));
      return;
    }
    if (message.type !== "send") return;
    const p = message.payload;
    if (!p || typeof p !== "object") return;

    if (p.type === "probe:info") { out("[INFO  ] " + p.msg); return; }
    if (p.type === "probe:error") { out("[ERROR ] " + p.msg); return; }
    if (p.type === "probe:bm-change") {
      /* v3.7：bm 是每场战斗重建的堆对象。战斗切换 / 重取后 decFrame 与
       * actFrame 都从新基准重新计数，沿用上一场（或标题界面误捕获对象）
       * 的 delta0 会让 L_render / gap 全错 —— 归零后由下一对样本重取。 */
      conv.dec = conv.act = conv.rest = null;
      conv.delta0 = conv.l_render = conv.l_dll = conv.gap = null;
      resetFrameGuard();
      out("[conv  ] BM changed " + (p.prev || "(first)") + " -> " + p.bm +
          " (" + (p.reason || "") + "); delta0 / L_render / gap baseline RESET");
      return;
    }
    if (p.type === "probe:batch" && Array.isArray(p.samples)) {
      gotSample = true;
      for (const s of p.samples) handleSample(s);
      return;
    }
    out("[WARN  ] unhandled message type=" + p.type);
  });
  script.logHandler = (level, text) => { if (text) out("[agent:" + level + "] " + text); };

  await script.load();

  /* 确认 agent 实际进入的模式与取址方式，作为安全性的可核对证据 */
  try {
    const inf = await script.exports.info();
    out("[agent ] mode=" + inf.mode + " hook_free=" + inf.hook_free +
        " long_hooks=" + inf.long_hooks +
        " bm_acquire=" + (inf.bm_acquire || "?") +
        " hook_acquire=" + (inf.hook_acquire ? "yes(passive x" + inf.hook_acquire_n + ")" : "no") +
        " inline_hooks=" + (inf.inline_hooks === undefined ? "?" : inf.inline_hooks) +
        " scan_rounds=" + (inf.scan_rounds === undefined ? "?" : inf.scan_rounds) +
        (inf.bm ? " bm=" + inf.bm : " bm=(waiting for battle)"));
    if (inf.bm_acquire === "hook") {
      out("[safety] v4.1 = pcrtool 同源：bm 由两个【被动】Interceptor 从正在执行的对象取，" +
          "热路径只做指针比较；全程不扫描内存、不写游戏内存、不改战斗逻辑。");
    }
  } catch (e) { out("[agent ] info unavailable: " + e.message); }

  /* 心跳：agent 的看门狗靠这个 ping 判断 host 是否还在。host 被直接关窗口强杀时，
   * agent 会在 heartbeat_ms * max_missed_heartbeats 后自行停机。v3 的 poll 模式
   * 本就没有长期 hook，因此即使这一步来不及执行也不会 revert 热点 trampoline。 */
  let pingTimer = null;
  if (S.heartbeat !== false) {
    pingTimer = setInterval(() => {
      try { Promise.resolve(script.exports.ping()).catch(() => {}); } catch (e) {}
    }, PING_MS);
  }

  startRateTimer();
  out("----------------------------------------------------------------");
  out(" LOADED. Enter a battle. NO auto-stop: press Q (or UI 停止) to stop gracefully.");
  if (!RELEASE) {
  out(" Columns: n=per-kind trigger seq  dt=ms since prev same-kind  df=frame delta");
  out("          RENDER decFrame = *(bm+0x1d4) ^ *(bm+0x1d0)    : cumulative render counter");
  out("          LOGIC  actFrame = round((init_rest - rest)/dtf) : logical frame from restTime");
  out("          !! two DIFFERENT counters / different bases -> NEVER compare absolute values");
  out("          !! screen prints 1 of every N per-kind samples; CSV is ALWAYS full-rate");
  out(" v3.4 LOGIC-FRAME CONVERSION (from decompiled AutoTimeline sources + local DLL IL):");
  out("          L_exact  = actFrame                 = round((initRest - rest)/dtFixed)  [AUTHORITATIVE]");
  out("          L_dll    = int(" + CONV_DLL_TOTAL + " - rest) * " + CONV_FPS +
      "          = DLL getLFrame(), 60-frame quantised   [comparison only]");
  out("          L_render = decFrame - delta0        ; delta0 = decFrame0 - actFrame0 (auto)");
  out("          gap      = L_render - actFrame      ; grows during UB cutscene / pause");
  out("          => 60FPS, no logic freeze: L_render ~= L_exact. If desynced, TRUST L_exact.");
  }
  out("----------------------------------------------------------------");

  /* v3.4：默认【不自动结束】。采集持续到用户主动停止（Q / Ctrl+C / UI 点停止），
   * 停止时仍走 stop() 的完整优雅摘钩流程；hook-free 模式下点 X 也安全。
   * 只有命令行显式 --seconds N>0 才限时，仅用于短测/调试，UI 不传该参数。 */
  if (CLI_SECONDS > 0) {
    out("[run   ] explicit --seconds " + CLI_SECONDS +
        "s (DEBUG limit only; default has NO auto-stop)");
    setTimeout(() => {
      out("[run   ] debug time limit reached, stopping gracefully");
      stop();
    }, CLI_SECONDS * 1000);
  } else {
    out("[run   ] NO auto-stop. Runs until Q / Ctrl+C / UI 停止 (graceful detach on stop).");
  }

  /* 6) 空窗诊断：每 5s 检查一次，仅当距上条样本 > 3s 时输出一条事实记录。
   *    向 agent 问一次状态，明确区分「agent 活着但帧号不推进（游戏暂停/演出/
   *    切后台）」与「agent 已 detached / 失联（采集链路问题）」。只记录，不判定。 */
  let stopping = false;
  gapTimer = setInterval(async () => {
    if (stopping) return;
    const idleSec = (Date.now() - lastSampleAt) / 1000;
    if (idleSec <= 3) { gapActive = false; return; }   /* 又来样本了 → 本段空窗结束 */
    if (Date.now() - lastGapReportAt < 5000) return;
    lastGapReportAt = Date.now();
    /* v3.2：一次连续暂停会被 5s 定时器反复报成几十条 WARN。
     * gapCount 只在「新一段空窗开始时」+1，同一段的后续报告只刷新时长。 */
    if (!gapActive) { gapCount += 1; gapActive = true; }
    if (idleSec > maxGapSec) maxGapSec = idleSec;
    let ag = "unavailable";
    try {
      const inf = await script.exports.info();
      ag = "seq=" + inf.seq + " paused=" + inf.paused + " detached=" + inf.detached +
           " bm=" + (inf.bm || "null") + " hook_free=" + inf.hook_free +
           " long_hooks=" + inf.long_hooks;
    } catch (e) { ag = "rpc.info FAILED: " + e.message; }
    out("[WARN  ] no samples for " + idleSec.toFixed(1) + "s (gap segment #" + gapCount +
        "; same pause reported every 5s)");
    out("         agent : " + ag);
    out("         fact  : frame counter not advancing in this window; no judgement made.");
    out("         check : battle paused / cutscene / app backgrounded? or agent detached?");
  }, 5000);
  setTimeout(() => {
    if (!gotSample) {
      out("[HINT  ] no samples after 5s -> check: battle started? BM captured?");
      out("         try hooks.<kind>.read.kind=\"counter\" to isolate hook-hit vs field-read");
      out("         check [ERROR] lines above for bm_null / bm_unmapped / address FAIL");
    }
  }, 5000);

  /* 7) 优雅退出：先在 agent 内主动摘钩，再 unload/detach，避开高频 hook 卸载竞态 */
  const stop = async (exitCode = 0) => {
    if (stopping) return;
    stopping = true;
    out("----------------------------------------------------------------");
    out(" stopping... detaching hooks inside agent FIRST (avoids revert race)");
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    try {
      const n = await script.exports.stop("host-stop");
      out("         agent detached listeners=" + n);
    } catch (e) { out("         (rpc.stop failed: " + e.message + ")"); }
    /* v3.8：等 agent 真正离开 Memory.scanSync 再 unload。在扫描进行中拆运行时，
     * 等于在游戏进程里释放正在被读的缓冲区 —— 是最可能「停止后闪退」的时机。
     * 最多等 2s；超时也只是回到旧行为，不会卡住。 */
    let idleOk = false;
    for (let i = 0; i < 20; i++) {
      try {
        const st = await script.exports.idle();
        if (!st.busy) { idleOk = true; break; }
      } catch (e) { idleOk = true; break; }   /* 已不可达，按空闲处理 */
      try { await new Promise(r => setTimeout(r, 100)); } catch (e) {}
    }
    out("         agent scan idle=" + idleOk + " (never unload inside Memory.scanSync)");
    try { await new Promise(r => setTimeout(r, DETACH_WAIT)); } catch (e) {}
    try { await script.unload(); } catch (e) {}
    try { await session.detach(); } catch (e) {}
    /* v3.6：不再 removeRemoteDevice —— 只 detach 本 session，不拆除/重连远程设备，
     * 避免扰动共用同一 frida-server 的其它客户端（pcrtool）。 */
    if (rateTimer) clearInterval(rateTimer);
    if (gapTimer) { clearInterval(gapTimer); gapTimer = null; }
    flushCsv();
    if (csvFd !== null) { try { fs.closeSync(csvFd); } catch (e) {} csvFd = null; }
    out(" total samples = " + total + "   (CSV: " + (CSV_ENABLE ? CSV_PATH : "disabled (debug OFF)") + ")");
    out(" capture gaps  = " + gapCount + " continuous segment(s) >3s, longest = " + maxGapSec.toFixed(1) +
        "s, run = " + ((Date.now() - runStartedAt) / 1000).toFixed(1) + "s");
    out("                 (a single long pause is WARNed every 5s but counted as ONE segment;)");
    out("                  frame counter frozen = game paused/cutscene/backgrounded, NOT a tool error)");
    out(" done. Run log: " + (LOG_ENABLE ? LOG_PATH : "(disabled: debug mode OFF)"));
    out(" SAFE TO CLOSE THIS WINDOW NOW (frida session fully detached).");
    closeLog();
    if (process.stdin.isTTY) { try { process.stdin.setRawMode(false); } catch (e) {} }
    process.exit(exitCode);
  };
  globalStop = stop;
  process.on("SIGINT", () => stop(0));
  process.on("SIGTERM", () => stop(0));

  /* 按 Q 立即优雅停止（比 Ctrl+C 直观）。raw 模式下 Ctrl+C 变成 \x03 字节，
   * 同样在这里接管；非交互控制台保留上面的 SIGINT/SIGTERM。 */
  if (process.stdin.isTTY) {
    try {
      process.stdin.setRawMode(true);
      process.stdin.resume();
      process.stdin.on("data", (d) => {
        const k = d.toString("utf8");
        if (k === "q" || k === "Q" || k === "\u0003") {
          out("[run   ] stop key pressed, stopping gracefully");
          stop();
        }
      });
    } catch (e) { /* 非交互 stdin，忽略 */ }
  } else if (UI_JSON) {
    /* UI 模式：stdin 是管道（非 TTY）。父进程写一行 q / stop 即可请求优雅停止，
     * 让 agent 先摘钩、flush CSV、detach session，而不是被强杀。 */
    try {
      process.stdin.resume();
      process.stdin.on("data", (d) => {
        const k = d.toString("utf8").trim().toLowerCase();
        if (k === "q" || k === "stop" || k === "quit") {
          out("[run   ] stop requested by UI (stdin), stopping gracefully");
          stop();
        }
      });
    } catch (e) {}
  }

  return new Promise(() => {});
}

run().then((code) => {
  if (rateTimer) clearInterval(rateTimer);
  flushCsv();
  if (csvFd !== null) { try { fs.closeSync(csvFd); } catch (e) {} csvFd = null; }
  closeLog();
  process.exit(code || 0);
}).catch((e) => {
  const srv = !!(e && e.code === "SERVER_NOT_READY");
  if (srv) {
    /* v4.1：这类失败是「设备侧服务没准备好」，不是采集逻辑错。
     * 用专用退出码 3 通知 UI 自动清残留 + 重开一轮，避免用户看到
     * 「流程自己停了」。 */
    err("[FATAL ] SERVER_NOT_READY: " + String((e && e.message) || e));
    err("         设备侧 frida-server 不可用（未运行 / 残留假死 / 端口未 LISTEN）。");
    err("         UI 版会自动清理并重开一轮；仍失败时用 pcrtool 连一次（它会拉起 huabanxie-base）");
    err("         或手动：adb -s " + SERIAL + " shell \"su -c 'killall huabanxie-base'\" 后重试。");
  } else {
    err("[FATAL ] " + (e && e.stack ? e.stack : e));
  }
  crashForensics("fatal: " + String((e && e.message) || e));
  err(" HINT: adb devices / adb -s " + SERIAL + " get-state / frida-server -l 0.0.0.0:" + PORT);
  err("       若提示 Connection closed = 设备侧 frida-server 没在跑：");
  err("       UI 版点【启动采集】会自动拉起（需 root）；CLI 版手动启动 huabanxie-base。");
  err("       若报 No such process，多为游戏已闪退：先 am force-stop 后重启游戏。");
  err(" Run log: " + (LOG_ENABLE ? LOG_PATH : "(disabled: debug mode OFF)"));
  if (rateTimer) clearInterval(rateTimer);
  flushCsv();
  if (csvFd !== null) { try { fs.closeSync(csvFd); } catch (e2) {} csvFd = null; }
  closeLog();
  process.exit(srv ? EXIT_SERVER_NOT_READY : 1);
});
