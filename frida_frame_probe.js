/*
 * frida_frame_probe.js — 最小渲染帧 / 逻辑帧验证探针（Frida agent）
 *
 * 用途：人工确认「能否准确读到两类帧」，不做自动化判定、不对齐、不下结论。
 * 每条触发记录：帧号(或计数)、时间戳、触发序列、原始内存值、错误信息。
 *
 * v3 安全修复（针对「点 X 强关控制台后游戏闪退」）：
 *   实测结论：优雅退出（Ctrl+C / --seconds）即使 listeners=2 也不会闪退；
 *   但 Windows 点窗口 X 触发 CTRL_CLOSE_EVENT，Node 进程被系统立即终止，
 *   host 来不及 rpc.stop()/unload()/detach()，frida-server 强制 unload 时
 *   revert 两个「每帧热点」inline hook，游戏进程随即被干净终止
 *   （无 tombstone / 无 Fatal signal，故不是 native 段错误）。
 *   v2 的 2 秒心跳看门狗来不及救：frida-server 侧的连接断开处理是立即的。
 *
 *   因此 v3 从「依赖用户正确关闭」改成「不依赖用户行为」：
 *   1) capture.mode="poll"（默认）：不再长期持有任何 Interceptor hook。
 *      只在极短窗口(默认 1.5s)挂一次一次性 hook 取 BattleManager 指针(bm)，
 *      拿到后立刻 detach；之后用 setInterval 纯读内存，帧号变化触发一条样本。
 *      采集全程 HOOK-FREE，即使 host 被强杀也没有热点 trampoline 需要 revert。
 *   2) capture.bm_address 可直接给 bm 地址 → 完全零 hook（连取址 hook 都不装）。
 *   3) capture.mode="hook" 保留 v2 的两路 Interceptor 实现，供对照验证。
 *   4) v3.4 起 host 默认【不自动结束】：采集持续到用户按 Q / Ctrl+C /
 *      UI 点「停止」，停止时仍走完整 rpc.stop()/unload()/detach() 优雅流程。
 *      因为采集期 HOOK-FREE，host 即使被强杀也不会因 revert 热点 trampoline
 *      而闪退游戏，安全性不依赖任何定时收尾。
 *
 *   保留 v2：rpc.stop / ping 心跳 / isMapped 野指针保护 / max_samples 自停。
 *   仍然：不做自动判定、不对齐、不改偏移、不写游戏内存、不点按。
 *
 *   v3.4 的「渲染帧 → 逻辑帧」换算在 host 侧做（见 frida_frame_probe.mjs
 *   文件头的反编译结论），agent 只负责原样上报 decFrame / actFrame / restTime。
 *
 * v3.6 安全修复（「游戏正在战斗中时点【采集】导致闪退」）：
 *   根因：v3 的 "HOOK-FREE" 只保证【取到 bm 之后】不保留长期 hook；启动阶段
 *   仍靠 Interceptor.attach(module+0x4bc1fce) 一次性 inline hook 取
 *   BattleManager 指针，1.5s 窗口到点 / 取到 bm 后立刻 detach(revert)。
 *   0x4bc1fce 是【每帧热点】；游戏已在战斗中时它被高频调用，patch 与 revert
 *   都落在热路径上 —— 这与本文件头 v3 实测过的「frida-server 强制 unload 时
 *   revert 每帧热点 inline hook -> 游戏进程被干净终止」是同一个竞态，只是
 *   触发点从「关窗口」前移到了「启动采集」。retryTimer 每 2s 重复挂/摘、
 *   releaseBm 也会重新挂，使风险窗口在战斗中无限重复。
 *   => 非战斗界面启动不热点、不复现；战斗中启动几乎必然闪退（消耗重开）。
 *
 *   修复：默认改为【全程零 inline hook】(capture.bm_acquire="scan")：
 *   bm 由只读内存特征扫描定位（dtFixed@+0x288 = 1/60f，回推 bm 后交叉校验
 *   initRest@+0x16c / restTime@+0x1e8 / XOR 渲染帧计数@+0x1d0,0x1d4）。
 *   扫描分批 setTimeout 让出线程、每秒一轮、全程只读、不写内存、不 patch
 *   任何游戏代码；扫不到就安静等待（等同原本的 "waiting for BM"）。
 *   因此游戏无论是否处于战斗中，采集流程都不会 revert 热点 trampoline。
 *   "hook" 取址策略保留为显式 opt-in，仅建议在进入战斗前使用。
 *
 * v3.7 双现象修复（用户实测复现）：
 *   A) 战斗中点【采集】仍闪退：v3.6 的只读扫描在【目标进程内】运行，
 *      bmLooksValid 对 cand = hit-0x288 直接 readFloat/readS32，却没先确认
 *      该地址可读；hit 靠近 rw- range 起点时整段 [cand,cand+0x288] 跨出
 *      已读区 -> 野指针原生解引用 -> 游戏进程终止（JS catch 接不住）。
 *      => 命中只允许回推到「扫描器刚读过的同一 range」内；扫描前复核
 *         range 仍 rw- 可读；isMapped 增加 protection 'r' 判定。
 *      另：ADB 的 tcp:1234 转发是【本机端口全局唯一】的，连接阶段无条件
 *      adb forward 会抢占 pcrtool 已建立的转发 -> 其 frida session 断开 ->
 *      unload 时 revert 每帧热点 hook -> 游戏干净终止（见 mjs / emulator_adb）。
 *   B) 进战斗前点【采集】后帧数冻结：state.bm 被当成进程级单例永久缓存，
 *      而 BattleManager 是每场战斗重建的堆对象；旧地址仍可读但内容不再
 *      更新，lastFrame 缓存又让「帧号不变就不上报」，UI 于是完全静止。
 *      => 周期只读复核 bm 字段 + 帧号停滞检测 -> 释放并重新只读扫描；
 *         重取优先找不同地址（地址复用 2 轮后接受同地址并重置帧号基准）；
 *         每次重新捕获发 probe:bm-change，host 重置 delta0 等换算基准。
 *   全程仍然零 inline hook、只读、不写游戏内存。
 *
 * 消息协议（send）：
 *   {type:"probe:info",  msg}
 *   {type:"probe:error", msg}
 *   {type:"probe:bm-change", bm, prev, reason}   （v3.7：战斗切换/重取）
 *   {type:"probe:batch", samples:[...]}
 *
 * v3.8（依据 2026-11-27 现场日志 probe_run.log + 5 个 CSV）
 *   现象：战斗结束 -> 停止 -> 再采集 -> 下一场；重复两次以上后帧数不再变化，
 *         且两个计数器「对不上」。
 *   日志事实：同一进程内 0x...ed5800 冻结在 frame=122、0x...789000 冻结在 188；
 *         agent 每 8s 在这两个地址之间来回捕获，bm-change 2 次/轮，样本 0~14 条。
 *   根因：bmLooksValid 只校验静态字段（dtFixed / initRest / rest 范围 / dec 范围）。
 *         战斗结束后 BattleManager 被释放，但堆块仍映射、字段仍是最后一帧的值，
 *         于是「死对象」100% 通过校验。扫描又是「第一个有效命中即返回」，顺序
 *         确定 -> 永远先命中死对象；release 后「优先找不同地址」的启发式恰好
 *         让它切到另一具死对象 —— 两台死对象乒乓，活的永远轮不到。
 *   修复：候选必须先在 bm_live_ms 内证明「帧号或剩余时间在推进」才接受，
 *         不推进的进短期黑名单并继续扫；bm 切换时清空每类帧号历史（d_frame）。
 *
 * v4.0（对齐 pcrtool 现场验证过的取址方案；v3.6~v3.9 的 scan 路线作废）
 *   现场事实：pcrtool 在同一台机器、同一个游戏、同一份 frida-server 上，
 *   战斗外启动 / 战斗内启动都不闪退；它从不扫描内存，而是【常驻被动 hook】：
 *     Interceptor.attach(il2cpp+0x4985242)  onEnter(args) -> bm = args[0]
 *     Interceptor.attach(il2cpp+0x4bc1fce)  onEnter      -> bm = ctx.rdi->[+0x160]
 *   帧号同样取自 decFrame = *(bm+0x1d4) ^ *(bm+0x1d0)。
 *   而 v3.6~v3.9 的「只读内存扫描」每秒遍历所有 rw- 大块（单块可达 96MB）：
 *     - 目标进程内 Choreographer 实测 "Skipped 57~60 frames!"（主线程被饿 1s），
 *       随后进程在无 tombstone / 无 am_crash / 无 Fatal signal 的情况下消失 ——
 *       这是被系统当作「无响应」清理，不是 native 段错误；
 *     - 扫描还要靠 dtFixed 特征 + 活性签名 + 黑名单去猜「哪具是活对象」，
 *       本质上是在没有对象引用的情况下做启发式，永不如直接拿执行中的 this。
 *   因此 v4.0：默认 bm_acquire="hook" —— 两个 hook 只在热路径上做「指针赋值」，
 *   不做 send、不读浮点、不分配；bm 由正在跑的游戏对象直接给出，天然是当前这
 *   一场的活对象，不需要扫描 / 黑名单 / 重取。scan 仅作显式 opt-in 保留。
 */

var GLOBAL = (typeof globalThis !== "undefined") ? globalThis : (function () { return this; })();

/* CLI 直连兜底配置；正常使用请以 probe_config.json 为准 */
var DEFAULT_CONFIG = {
  target: { module: "libil2cpp.so", module_wait_ms: 30000 },
  safety: {
    map_check: true,
    heartbeat: true,
    heartbeat_ms: 500,
    max_missed_heartbeats: 4
  },
  capture: { mode: "poll", poll_ms: 5, batch_size: 20, batch_ms: 50, max_samples: 0 },
  hooks: {
    render: {
      enable: true, label: "RENDER",
      at: { by: "il2cpp", ns: "Elements.Battle", cls: "BattleManager", method: "Update", argc: 0 },
      bm_source: { kind: "arg", index: 0 },
      read: { kind: "decframe", frameCount: "0x1e0" }
    },
    logic: {
      enable: true, label: "LOGIC",
      read: {
        kind: "activeframe",
        restTime: "0x1f8", startRemainTime: "0x17c", dtFixed: "0x2a8"
      }
    }
  }
};

var CONFIG = GLOBAL.__PROBE_CONFIG__ || DEFAULT_CONFIG;

/* ---------------- 小工具 ---------------- */

function toNum(v) {
  if (typeof v === "number") return v;
  if (typeof v === "string") {
    var n = parseInt(v, 0);            /* 支持 "0x..." 与十进制字符串 */
    return isNaN(n) ? 0 : n;
  }
  return 0;
}

function safety() { return CONFIG.safety || {}; }
function cfgCap() { return CONFIG.capture || {}; }
function maxSamples() { return toNum(cfgCap().max_samples || 0); }
function capMode() { return String(cfgCap().mode || "poll").toLowerCase(); }

function findModule(name) {
  try {
    var m = Process.findModuleByName(name);
    if (m) return m;
  } catch (e) {}
  return null;
}

/* 地址映射检查：挡住完全未映射的野指针（已释放但内存仍映射的悬垂指针挡不住，
 * 但至少避免最致命的 access violation 直接终止目标进程）。
 * v3.7：额外要求 protection 首字母为 'r'。rw- 快照到扫描之间若被 mprotect
 * 成 --p / -w-，继续 readFloat 会在【目标进程内】直接解引用不可读页 ——
 * Frida 的 NativePointer.read* 不做边界检查，JS try/catch 接不住 native 错误。 */
function isMapped(addr) {
  if (safety().map_check === false) return true;
  try {
    if (typeof Process.findRangeByAddress !== "function") return true;  /* 老版本降级 */
    var r = Process.findRangeByAddress(addr);
    if (!r) return false;
    var prot = String(r.protection || "r");
    return prot.charAt(0) === "r";
  } catch (e) { return false; }
}

/* 同一 bm 通常连续多帧不变，缓存检查结果以免每帧遍历 ranges */
var bmCache = { s: null, ok: false };
function bmUsable(bm) {
  if (!bm || bm.isNull()) return false;
  var s = bm.toString();
  if (s !== bmCache.s) { bmCache.s = s; bmCache.ok = isMapped(bm); }
  return bmCache.ok;
}

/* v0.4.3：il2cpp 方法定位（抗游戏更新偏移变化）
 * 通过 libil2cpp 导出 API 按「命名空间 + 类名 + 方法名 + 参数个数」查 MethodInfo，
 * 取首字段 methodPointer（函数绝对地址）。只要类名/方法名不变，游戏更新重编译后
 * 仍然指向正确函数，无需再手改 RVA。仅解析阶段跑几次 API，不进每帧热路径。 */
var il2cppBind = null;
function il2cppApi(mod) {
  if (il2cppBind) return il2cppBind;
  if (!mod) return null;
  function sym(n) {
    var p = null;
    try { p = mod.findExportByName(n); } catch (e) {}
    if (!p) { try { p = Module.findExportByName(mod.name, n); } catch (e2) {} }
    return p;
  }
  var need = ["il2cpp_domain_get", "il2cpp_domain_assembly_open", "il2cpp_assembly_get_image",
              "il2cpp_class_from_name", "il2cpp_class_get_method_from_name"];
  var s = {};
  for (var i = 0; i < need.length; i++) {
    var a = sym(need[i]);
    if (!a) return null;
    s[need[i]] = a;
  }
  il2cppBind = {
    domain: new NativeFunction(s.il2cpp_domain_get, "pointer", []),
    asmOpen: new NativeFunction(s.il2cpp_domain_assembly_open, "pointer", ["pointer", "pointer"]),
    asmImg: new NativeFunction(s.il2cpp_assembly_get_image, "pointer", ["pointer"]),
    clsFrom: new NativeFunction(s.il2cpp_class_from_name, "pointer", ["pointer", "pointer", "pointer"]),
    methodFrom: new NativeFunction(s.il2cpp_class_get_method_from_name, "pointer", ["pointer", "pointer", "int"])
  };
  return il2cppBind;
}
function resolveIl2cppMethod(mod, at) {
  var api = il2cppApi(mod);
  if (!api) return { addr: null, desc: "il2cpp exports not found (module=" + (mod && mod.name) + ")" };
  var asmName = String(at.asm || "Assembly-CSharp");
  var ns = String(at.ns || "");
  var cls = String(at.cls || at.className || "");
  var mname = String(at.method || at.name || "");
  var argc = Math.max(0, toNum(at.argc || 0));
  var dom = api.domain();
  if (!dom || dom.isNull()) return { addr: null, desc: "il2cpp_domain_get() null" };
  var asm = api.asmOpen(dom, Memory.allocUtf8String(asmName));
  if (!asm || asm.isNull()) return { addr: null, desc: "assembly not found: " + asmName };
  var img = api.asmImg(asm);
  if (!img || img.isNull()) return { addr: null, desc: "image null for " + asmName };
  var klass = api.clsFrom(img, Memory.allocUtf8String(ns), Memory.allocUtf8String(cls));
  if (!klass || klass.isNull()) return { addr: null, desc: "class not found: " + ns + "." + cls };
  var mi = api.methodFrom(klass, Memory.allocUtf8String(mname), argc);
  if (!mi || mi.isNull()) return { addr: null, desc: "method not found: " + ns + "." + cls + "." + mname + "(" + argc + ")" };
  var fn = mi.readPointer();
  if (!fn || fn.isNull()) return { addr: null, desc: "methodPointer null: " + mname };
  return { addr: fn, desc: "il2cpp " + ns + "." + cls + "." + mname + "(" + argc + ")" };
}

/* 解析 hook 地址：offset/rva | absolute | export/symbol | il2cpp 方法名 | pattern/scan */
function resolveHookAddress(mod, at) {
  at = at || {};
  var by = String(at.by || "offset").toLowerCase();

  if (by === "offset" || by === "rva") {
    return { addr: mod.base.add(toNum(at.value)), desc: "module+" + String(at.value) };
  }
  if (by === "absolute" || by === "abs") {
    return { addr: ptr(toNum(at.value)), desc: "abs " + String(at.value) };
  }
  if (by === "export" || by === "symbol") {
    var a = null;
    try {
      a = (typeof mod.findExportByName === "function")
        ? mod.findExportByName(at.name)
        : Module.findExportByName(mod.name, at.name);
    } catch (e) {}
    if (!a || a.isNull()) return { addr: null, desc: "export not found: " + at.name };
    return { addr: a, desc: "export " + at.name };
  }
  if (by === "il2cpp" || by === "il2cpp_method" || by === "method") {
    return resolveIl2cppMethod(mod, at);
  }
  if (by === "pattern" || by === "scan") {
    var size = mod.size || 0;
    var hits = Memory.scanSync(mod.base, size, at.pattern);
    if (!hits.length) return { addr: null, desc: "pattern 0 hits: " + at.pattern };
    return {
      addr: hits[0].address,
      desc: "pattern hit#1/" + hits.length + " (" + at.pattern + ")"
    };
  }
  return { addr: null, desc: "unknown at.by=" + by };
}

/* 从 onEnter 的 args / 寄存器取 BattleManager 指针(bm) */
function resolveBm(ctx, args, src) {
  src = src || { kind: "arg", index: 0 };
  var kind = String(src.kind || "arg").toLowerCase();
  var p = null;

  if (kind === "arg") p = args[toNum(src.index)];
  else if (kind === "reg") p = ctx ? ctx[src.reg] : null;   /* x64: rdi, arm64: x0 */
  else if (kind === "absolute") p = ptr(toNum(src.value));

  if (!p || p.isNull()) return null;
  if (src.deref !== undefined && src.deref !== null && src.deref !== "") {
    var slot = p.add(toNum(src.deref));
    if (!isMapped(slot)) return null;
    p = slot.readPointer();
    if (!p || p.isNull() || !bmUsable(p)) return null;
  }
  if (!bmUsable(p)) return null;
  return p;
}

/* 读帧号。bm 为空时仍返回一条记录，用于区分「hook 未命中」与「取址失败」 */
function readFrame(bm, spec) {
  spec = spec || { kind: "counter" };
  var kind = String(spec.kind || "counter").toLowerCase();
  var out = { frame: null, extra: {} };
  if (!bm) return out;
  if (kind === "counter") return out;                 /* 只记触发序列 */
  if (!bmUsable(bm)) { out.extra = { read_err: "bm_unmapped" }; return out; }

  if (kind === "decframe") {
    /* pcrtool decFrame: *(bm+0x1d4) ^ *(bm+0x1d0) */
    var o = toNum(spec.frameCount);
    var a = bm.add(o).readS32();                     /* *(bm+0x1d0) */
    var b = bm.add(o + 4).readS32();                 /* *(bm+0x1d4) */
    out.frame = (a ^ b) | 0;
    out.extra = { raw_a: a, raw_b: b };
    return out;
  }

  if (kind === "activeframe") {
    /* pcrtool activeFrameOf: round((initRest - rest) / dtFixed) */
    var rest = bm.add(toNum(spec.restTime)).readFloat();
    var ir = bm.add(toNum(spec.startRemainTime)).readFloat();
    var dt = bm.add(toNum(spec.dtFixed)).readFloat();
    out.extra = { rest: rest, init_rest: ir, dt_fixed: dt };
    if (ir > 0 && dt > 0) {
      out.frame = Math.round((ir - rest) / dt);
    } else {
      out.frame = -1;
      out.extra.read_err = "init_rest_or_dt_invalid";
    }
    return out;
  }

  if (kind === "raw") {
    out.frame = bm.add(toNum(spec.offset)).readS32();
    return out;
  }

  out.extra = { read_err: "unknown_read_kind:" + kind };
  return out;
}

/* ---------------- 采样状态 / 生命周期 ---------------- */

var state = {
  seq: 0, kinds: {}, started: Date.now(), errors: 0,
  paused: false, detached: false, lastPing: Date.now(), pinged: false,
  bm: null, bmFrom: null, lastFrame: {}, lastCounter: {}, waitWarned: false, bmLost: 0,
  /* v3.7：bm 是【每场战斗重建】的堆对象，不是进程级单例。这两个时间戳用于
   * 「战斗切换后旧 bm 仍可读但内容不再更新」的失效检测（现象 B）。 */
  lastFrameAt: 0, lastValidateAt: 0, lastCapturedBm: null,
  /* 重取中：优先找与 prevBm 不同的新对象；若若干轮只有同一地址（il2cpp
   * 复用堆地址），再接受它并重新上报帧号。 */
  prevBm: null, reacquiring: false, reacquireRounds: 0,
  /* v4.0：hook 模式的场次识别与「打完一仗」提示 */
  lastRest: null, stallWarned: false
};
var listeners = [];          /* mode=hook 的长期 listener */
var buf = [];
var flushTimer = null;
var hbTimer = null;

/* mode=poll 的取址状态：一次性 hook 只在极短窗口内存在 */
var probe = { listener: null, timer: null, retryTimer: null, addr: null, src: null, desc: "" };
var pollTimer = null;

function flush() {
  if (!buf.length) return;
  var b = buf;
  buf = [];
  try { send({ type: "probe:batch", samples: b }); }
  catch (e) { /* 会话可能已断开，不掩盖主流程 */ }
}

function emitSample(rec) {
  buf.push(rec);
  var bs = toNum(cfgCap().batch_size || 1);
  if (bs < 1) bs = 1;
  if (buf.length >= bs) flush();
}

/* 主动停机：在 agent 的 JS 线程里同步执行。
 * mode=hook : 先置 paused 让在途 onEnter 早退，再逐个 listener.detach()
 * mode=poll : 停轮询 + 摘掉一次性取址 hook（长期 listener 本就为 0） */
function detachHooks(reason) {
  if (state.detached) return 0;
  state.detached = true;
  state.paused = true;
  if (flushTimer !== null) { try { clearInterval(flushTimer); } catch (e) {} flushTimer = null; }
  if (hbTimer !== null) { try { clearInterval(hbTimer); } catch (e) {} hbTimer = null; }
  if (pollTimer !== null) { try { clearInterval(pollTimer); } catch (e) {} pollTimer = null; }
  if (probe.retryTimer !== null) { try { clearInterval(probe.retryTimer); } catch (e) {} probe.retryTimer = null; }
  pend = null;
  if (typeof scan !== "undefined") {
    if (scan.timer !== null) { try { clearTimeout(scan.timer); } catch (e) {} scan.timer = null; }
    scan.active = false;
  }
  probeDetach();
  var n = 0;
  for (var i = 0; i < listeners.length; i++) {
    try { listeners[i].detach(); n++; } catch (e) {}
  }
  listeners = [];
  try { flush(); } catch (e) {}
  try {
    send({ type: "probe:info",
           msg: "HOOKS DETACHED (" + reason + ") listeners=" + n +
                " mode=" + capMode() + " seq=" + state.seq });
  } catch (e) {}
  return n;
}

function sample(kind, label, bm, hookDesc, readSpec, forcedErr) {
  var now = Date.now();
  var st = state.kinds[kind];
  if (!st) st = state.kinds[kind] = { n: 0, lastT: null, lastF: null };
  st.n += 1;
  var seq = ++state.seq;

  var dt = (st.lastT === null) ? null : (now - st.lastT);
  var r;
  try { r = readFrame(bm, readSpec); }
  catch (e) { r = { frame: null, extra: { read_err: "exception:" + e.message } }; }

  var df = (st.lastF === null || r.frame === null) ? null : (r.frame - st.lastF);
  st.lastT = now;
  st.lastF = r.frame;

  var rec = {
    seq: seq,
    kind: kind,
    label: label,
    n: st.n,                       /* 该类帧的触发序列 */
    t_dev_ms: now,                /* agent 侧墙钟，两类帧同一时钟域 */
    t_rel_ms: now - state.started,
    dt_ms: dt,                    /* 距同类上一条的时间差 */
    frame: r.frame,               /* 帧号；counter 模式为 null */
    d_frame: df,                  /* 帧号增量 */
    bm: bm ? bm.toString() : null,
    hook: hookDesc,
    err: forcedErr || r.extra.read_err || null
  };
  for (var k in r.extra) {
    if (k !== "read_err" && Object.prototype.hasOwnProperty.call(r.extra, k)) rec[k] = r.extra[k];
  }
  emitSample(rec);

  if (maxSamples() > 0 && state.seq >= maxSamples()) {
    detachHooks("max_samples reached (" + maxSamples() + ")");
  }
}

/* host 主动 flush / 心跳 / 停止。ping 由 host 定时调用，是看门狗的存活信号。 */
rpc.exports = {
  flush: function () { flush(); return state.seq; },
  info: function () {
    return { seq: state.seq, paused: state.paused, detached: state.detached,
             kinds: Object.keys(state.kinds), listeners: listeners.length,
             mode: capMode(), bm: state.bm ? state.bm.toString() : null,
             /* hook_free = 没有任何「长期」inline hook；poll 模式下恒为 true。
              * 等待 bm 时 oneshot_probe 可能在 1.5s 短窗口内活动，单独列出以免误读。 */
             hook_free: capMode() === "poll" && listeners.length === 0,
             long_hooks: listeners.length,
             oneshot_probe: probe.listener !== null ? "active(short window)" : "none",
             /* v3.6 可核对的安全证据：bm_acquire / 实际 inline hook 数 / 扫描轮次 */
             bm_acquire: bmAcquire(),
             inline_hooks: listeners.length + (probe.listener !== null ? 1 : 0),
             /* v4.0：hook 取址的现场证据 —— 装了几个被动 hook / 采用过几次 BM */
             hook_acquire: hookAcq.installed,
             hook_acquire_n: hookAcq.n,
             bm_adopted: hookAcq.adoptN,
             scan_rounds: (typeof scan !== "undefined") ? scan.round : 0,
             scan_active: (typeof scan !== "undefined") ? scan.active : false,
             /* v3.8 诊断：挂起候选 / 已否决对象数 / 本轮是否仍在扫描 */
             bm_pending: pend !== null,
             bm_rejected: (typeof scan !== "undefined") ? scan.rejected : 0,
             bm_denied: Object.keys(bmDeny).length };
  },
  ping: function () { state.lastPing = Date.now(); state.pinged = true; return state.seq; },
  /* v3.8：host 在 script.unload() 之前等这个归零 —— 绝不在 Memory.scanSync
   * 进行中拆运行时（那是在目标进程里释放正在被读的缓冲区）。 */
  idle: function () {
    return { busy: (typeof scan !== "undefined" && scan.busy === true),
             pending: pend !== null,
             scan_active: (typeof scan !== "undefined") ? scan.active : false,
             detached: state.detached };
  },
  stop: function (reason) { return detachHooks("rpc.stop:" + (reason || "")); },
  detach: function () { return detachHooks("rpc.detach"); }
};

/* timers —— 在 script.load() 时就生效，覆盖 module 等待期 */
var flushMs = toNum(cfgCap().batch_ms || 50);
if (flushMs < 5) flushMs = 5;
flushTimer = setInterval(flush, flushMs);

if (safety().heartbeat !== false) {
  var hbMs = toNum(safety().heartbeat_ms || 500);
  if (hbMs < 100) hbMs = 500;
  var maxMiss = toNum(safety().max_missed_heartbeats || 4);
  if (maxMiss < 2) maxMiss = 4;
  hbTimer = setInterval(function () {
    if (state.detached) return;
    /* v4.1：宽限期 —— 第一条 ping 到达前不做超时判定。
     * 旧逻辑在 script.load() 之后、host 第一次 ping 之前就开始计时；
     * 若这一刻 RPC 稍慢（战斗中/模块刚加载），agent 会把自己静默摘钩：
     * poll 停了、hook 没了，host 却还在刷「waiting for BM」，
     * 用户看到的就是「采集看着在跑，进战斗却永远没有帧」。 */
    if (!state.pinged) return;
    var gap = Date.now() - state.lastPing;
    if (gap > hbMs * maxMiss) detachHooks("heartbeat timeout " + gap + "ms (host gone?)");
  }, hbMs);
}

/* ---------------- mode=poll：一次性取址 + 纯内存轮询（HOOK-FREE） ---------------- */

/* ---------------- v3.6：全程零 inline hook 的 bm 只读定位 ----------------
 * 绝不在游戏进程里安装/回滚任何 Interceptor hook。
 * 依据：BattleManager 对象内固定偏移存有 dtFixed(float,+0x288,约 1/60)、
 *       startRemainTime(float,+0x16c)、restTime(float,+0x1e8)、
 *       XOR 渲染帧计数(int@+0x1d0 ^ int@+0x1d4)。
 * 做法：在可读可写内存里扫描 dtFixed 特征字节，命中地址回推 0x288 得到候选
 *       bm，再用多个字段交叉校验；全程只 readFloat/readS32，不写内存。
 * 扫描分批执行（每块一个 setTimeout）、每轮间隔可配，避免占用游戏线程。
 * 注意：Frida agent 的 JS 跑在注入线程而非游戏主线程，只读内存不会阻塞战斗。
 */
function bmAcquire() {
  var a = String(cfgCap().bm_acquire || "hook").toLowerCase();
  /* v4.0：默认 hook（= pcrtool 同源）。scan 需要显式写 "scan" 才启用。 */
  return (a === "scan") ? "scan" : "hook";
}
function scanCfg() { return cfgCap().bm_scan || {}; }

var scan = {
  round: 0, ranges: [], idx: 0, timer: null,
  active: false, hits: 0, patErrWarned: false,
  /* v3.8：busy = 正处在一次 scanStep 里（可能正在 Memory.scanSync）。
   * host 停止采集时必须等它归零再 script.unload()，否则会在扫描中途拆运行时。 */
  busy: false,
  verifyTried: 0,        /* 本轮已尝试验证的候选数（限额，防止一轮里死对象太多） */
  idleRounds: 0,         /* 连续「扫不到会动候选」的轮数 -> 拉长间隔降压 */
  rejected: 0
};

/* Frida 17 的 Memory.scanSync 要求 pattern 首尾都是确定字节，
 * "?? 88 88 3C" / "88 88 3C ??" 会报 "invalid match pattern"（实测 17.18.0）。
 * 因此改用固定字节特征，并给精确 / 宽松两个兜底：
 *   1/60f = 0x3C888889 -> 小端 89 88 88 3C  -> 命中地址 bm+0x288
 *   宽松匹配   88 88 3C                    -> 命中地址 bm+0x289
 * 两者都由 dt_patterns 的 off 回推到 bm，再用 bmLooksValid 交叉校验。 */
function scanPatterns() {
  var raw = scanCfg().dt_patterns;
  var out = [];
  if (raw && raw.length) {
    for (var i = 0; i < raw.length; i++) {
      var it = raw[i];
      out.push({ pat: String(it.pat || it), off: toNum(it.off || "0x2a8") });
    }
    return out;
  }
  var one = scanCfg().dt_pattern;
  if (one) return [{ pat: String(one), off: toNum(scanCfg().dt_pattern_offset || "0x2a8") }];
  return [
    { pat: "89 88 88 3C", off: 0x2a8 },
    { pat: "88 88 3C",    off: 0x2a9 }
  ];
}

/* 交叉校验候选 bm。
 * v3.7：读之前必须先确认整段 [p, p+0x288] 都落在可读映射内。
 * 此前这里直接 readFloat/readS32，而 cand = hit - 0x288 在 hit 靠近 range
 * 起点时会跨出可读区 —— 在目标进程内解引用野指针会直接终止游戏，
 * 且 JS 的 try/catch 捕获不了 native 内存错误（现象 A 的采集阶段根因）。 */
function bmLooksValid(p) {
  if (!bmUsable(p) || !bmUsable(p.add(0x2a8))) return false;
  try {
    var dt = p.add(0x2a8).readFloat();
    if (!(dt > 0.0001 && dt < 0.1)) return false;                 /* dtFixed ~ 1/60 */
    var ir = p.add(0x17c).readFloat();
    if (!(ir > 1 && ir < 600)) return false;                      /* 初始剩余时间 */
    var rest = p.add(0x1f8).readFloat();
    if (!(rest >= 0 && rest <= ir + 1)) return false;             /* 当前剩余时间 */
    var dec = (p.add(0x1e0).readS32() ^ p.add(0x1e4).readS32()) | 0;
    if (dec < 0 || dec > 20000000) return false;                  /* XOR 渲染帧计数 */
    return true;
  } catch (e) { return false; }
}

/* v3.7：bm 重新捕获时通知 host 重置换算基准（delta0 / l_render / gap）。
 * 战斗切换后 decFrame 与 actFrame 都从新基准重新计数，沿用上一场（或标题
 * 界面误捕获对象）的 delta0 会让 L_render / gap 全错。地址复用（同一场战斗
 * 重建 BM 时 il2cpp 可能复用堆地址）也必须重置，故每次捕获都发。 */
function notifyBmChange(bm, reason) {
  var s = String(bm);
  var prev = state.lastCapturedBm;
  state.lastCapturedBm = s;
  try {
    send({ type: "probe:bm-change", bm: s, prev: prev, reason: reason });
  } catch (e) {}
}

/* ---------------- v3.8：候选活性验证（现象「帧数不动」的正面修复） ----------------
 * 判断「这具 BM 是不是当前这场战斗的活对象」只有一个可靠信号：它的帧号/剩余
 * 时间还在变。战斗结束后对象被释放、字段定格，读起来完全合法但永远不动。
 * 所以：候选先挂起 -> 记录签名 -> bm_live_ms 内再看一次 -> 变了才接受。
 */
var pend = null;      /* { addr, sig, at, from, tries } 待验证候选 */
var bmDeny = {};      /* addr -> { exp, n } 短期黑名单：已证明不动的对象 */
var bmSpan = null;    /* { base, end } 捕获时 bm 所在的可读 range，用于读前守卫 */

function denyMs() {
  var v = toNum(cfgCap().bm_deny_ms || 5000);
  return v < 500 ? 5000 : v;
}

/* 活性签名：渲染帧（XOR）+ 剩余时间。活对象每 16ms 就会变，死对象永不变。 */
function sigOf(bm) {
  try {
    var a = bm.add(0x1e0).readS32();
    var b = bm.add(0x1e4).readS32();
    var rest = bm.add(0x1f8).readFloat();
    return ((a ^ b) | 0) + "|" + rest;
  } catch (e) { return null; }
}

/* 记录 bm 所在 range，并要求整个字段区 [bm, bm+0x2a0] 落在同一个可读 range 内。 */
function spanOf(bm) {
  try {
    var r = Process.findRangeByAddress(bm);
    if (!r) return null;
    var end = r.base.add(r.size);
    if (bm.add(0x300).compare(end) > 0) return null;
    return { base: r.base, end: end };
  } catch (e) { return null; }
}

/* 读值前的结构性守卫：range 首地址变了 / 变小了 / 不再可读 -> 一律否决。
 * 战斗结束后 il2cpp 归还并合并堆块，旧 bm 的地址可能已被 munmap 或改保护，
 * 这时任何 read* 都是在目标进程里解引用 —— 会把游戏一起带走。
 * 该检查会解析 /proc/self/maps，只在复核节拍（bm_validate_ms）里做，不做每帧。 */
function spanOk(bm) {
  if (!bmSpan || !bm) return true;                 /* 未记录则不阻断 */
  try {
    if (bm.compare(bmSpan.base) < 0 || bm.compare(bmSpan.end) > 0) return false;
    var r = Process.findRangeByAddress(bm);
    if (!r) return false;
    if (String(r.protection || "r").charAt(0) !== "r") return false;
    return r.base.compare(bmSpan.base) === 0;
  } catch (e) { return false; }
}

/* bm 切换必须清空「每类帧号历史」，否则第一对样本会跨对象相减
 * （现场 CSV 里 d_frame = -66 / +66 就是这么来的）。 */
function wipeFrameHistory() {
  state.lastFrame = {};
  state.lastCounter = {};
  for (var k in state.kinds) {
    if (!Object.prototype.hasOwnProperty.call(state.kinds, k)) continue;
    state.kinds[k].lastF = null;
    state.kinds[k].lastT = null;
  }
}

function sweepDeny() {
  var now = Date.now();
  var ks = Object.keys(bmDeny);
  for (var i = 0; i < ks.length; i++) {
    if (bmDeny[ks[i]].exp <= now) delete bmDeny[ks[i]];
  }
  /* 上限保护：极端情况下（大量误判）不要无限增长 */
  ks = Object.keys(bmDeny);
  if (ks.length > 256) {
    for (var j = 0; j < ks.length - 256; j++) delete bmDeny[ks[j]];
  }
}

function startVerify(bm, from) {
  pend = { addr: bm, sig: sigOf(bm), at: Date.now(), from: from, tries: 1 };
  scan.verifyTried += 1;
}

function acceptPending() {
  var bm = pend.addr, from = pend.from;
  pend = null;
  if (!bmLooksValid(bm) || !bmUsable(bm)) {
    rejectAddr(bm, "vanished during verify");
    if (!state.detached) setTimeout(scanStep, 0);   /* 继续扫下一块 */
    return;
  }
  bmSpan = spanOf(bm);
  state.bm = bm;
  state.bmFrom = from;
  state.lastFrameAt = Date.now();
  state.lastValidateAt = Date.now();
  state.waitWarned = false;
  state.reacquiring = false;
  state.reacquireRounds = 0;
  scan.active = false;
  scan.idleRounds = 0;
  wipeFrameHistory();
  send({ type: "probe:info",
         msg: "BM captured @ " + bm + " by ZERO-HOOK read-only scan " +
              "(bm_acquire=scan, round=" + scan.round + ", liveness confirmed). " +
              "NO Interceptor hook has EVER been installed in this process." });
  notifyBmChange(bm, "acquired / battle switched (liveness confirmed)");
}

function rejectAddr(bm, reason, sig) {
  var key = String(bm);
  var now = Date.now();
  var rec = bmDeny[key];
  /* sig = 被否决那一刻的「死签名」。il2cpp 会复用同一个堆地址给下一场战斗，
   * 有了它就能在扫描时一眼看出「这个地址已经换了对象」，不必死等黑名单过期。 */
  if (rec) { rec.n += 1; rec.exp = now + denyMs() * (rec.n >= 2 ? 4 : 1); if (sig) rec.sig = sig; }
  else { bmDeny[key] = { exp: now + denyMs(), n: 1, sig: sig || null }; }
  scan.rejected += 1;
  if (scan.rejected <= 12) {
    send({ type: "probe:info",
           msg: "candidate " + key + " REJECTED (" + reason + "): frame/rest not advancing " +
                "-> finished-battle object, NOT the live battle. " +
                "Blacklisted " + Math.round(denyMs() / 1000) + "s and keep scanning (read-only)." });
  }
}

function rejectPending(reason) {
  var bm = pend ? pend.addr : null;
  var sig = pend ? pend.sig : null;
  pend = null;
  if (bm) rejectAddr(bm, reason, sig);
  sweepDeny();
  if (!state.detached && !state.bm) setTimeout(scanStep, 0);   /* 从 scan.idx 继续 */
}

/* 由 pollOnce 每 poll_ms 驱动；不变就一直等到窗口结束 */
function verifyTick() {
  if (pend === null) return;
  var liveMs = toNum(cfgCap().bm_live_ms || 700);
  if (liveMs < 100) liveMs = 700;
  var s = sigOf(pend.addr);
  if (s === null) { rejectPending("unreadable during verify"); return; }
  if (s !== pend.sig) { acceptPending(); return; }
  var waited = Date.now() - pend.at;
  if (waited >= liveMs) rejectPending("no change in " + waited + "ms");
}

function collectScanRanges() {
  var out = [];
  try {
    var rs = Process.enumerateRanges("rw-");
    var minB = toNum(scanCfg().min_range_bytes || (64 * 1024));
    var maxB = toNum(scanCfg().max_range_bytes || (96 * 1024 * 1024));
    for (var i = 0; i < rs.length; i++) {
      var r = rs[i];
      if (!r || !r.base || r.size < minB || r.size > maxB) continue;
      out.push(r);
    }
  } catch (e) {}
  out.sort(function (a, b) { return b.size - a.size; });         /* 大堆优先 */
  return out;
}

/* v3.8：scanStep 里可能正跑着 Memory.scanSync（单块可达几十 MB）。以前停止
 * 采集只等 200ms 就 script.unload()，若正好落在扫描中途，Frida 会边扫描边拆
 * 运行时 —— 那是在目标进程内 free 掉正在被读的缓冲区，是很典型的崩游戏时机。
 * 现在用一个 busy 标志把它包起来，host 通过 rpc.idle() 等它归零后才 unload。 */
function scanStep() {
  scan.busy = true;
  try {
    scanStepInner();
  } catch (e) {
    scan.busy = false;
    try { send({ type: "probe:error", msg: "scanStep exception: " + (e && e.message) }); } catch (e2) {}
    if (!state.detached && !state.bm) setTimeout(scanStep, 0);
    return;
  }
  scan.busy = false;
}

function scanStepInner() {
  if (state.detached || state.bm) { scan.active = false; return; }
  if (bmAcquire() !== "scan") { scan.active = false; return; }
  if (scan.idx >= scan.ranges.length) {
    scan.round += 1;
    scan.active = false;
    if (state.reacquiring) state.reacquireRounds += 1;
    if (scan.round % 10 === 0) {
      send({ type: "probe:info",
             msg: "scan: round=" + scan.round + " ranges=" + scan.ranges.length +
                  " dtFixed candidates=" + scan.hits +
                  " -> no valid BM yet (still read-only, zero hooks) " +
                  "[waiting for battle / check offsets if this persists]" });
    }
    var every = toNum(scanCfg().interval_ms || 1000);
    if (every < 200) every = 1000;
    /* v3.8：连续多轮都扫不到「会动」的候选（不在战斗 / 战斗暂停）时拉长间隔。
     * 捕获到 bm 后根本不扫，所以这里只影响「确实没仗可采」的空转负载。 */
    scan.idleRounds += 1;
    if (scan.idleRounds >= 3) {
      var idleEvery = toNum(scanCfg().idle_interval_ms || 3000);
      if (idleEvery > every) every = idleEvery;
    }
    if (scan.timer !== null) { try { clearTimeout(scan.timer); } catch (e) {} }
    scan.timer = setTimeout(startScanRound, every);
    return;
  }
  var r = scan.ranges[scan.idx++];
  /* v3.7：enumerateRanges 只是快照。战斗中 il2cpp GC / Unity allocator 会
   * mprotect / munmap 堆块，扫描窗口内 range 可能失效。扫描前复核一次，
   * 任何不符就整块跳过（纯只读，绝不写内存）。 */
  try {
    var cur = Process.findRangeByAddress(r.base);
    if (!cur || String(cur.protection || "r").charAt(0) !== "r" ||
        toNum(cur.size) < toNum(r.size)) {
      setTimeout(scanStep, 0);
      return;
    }
  } catch (e) {
    setTimeout(scanStep, 0);
    return;
  }
  var pats = scanPatterns();
  for (var pi = 0; pi < pats.length; pi++) {
    var spec = pats[pi];
    try {
      var hits = Memory.scanSync(r.base, r.size, spec.pat);
      var lim = toNum(scanCfg().max_hits_per_range || 4000);
      if (lim < 1) lim = 4000;
      for (var j = 0; j < hits.length && j < lim; j++) {
        var cand;
        try {
          /* v3.7 决定性边界保护：bmLooksValid 会读 [cand, cand+0x288]，
           * 即 [hit-off, hit]。只有 hit 距本 range 起点 >= off+8 时，
           * 整段才落在「扫描器刚刚成功读过的同一 range」内，绝不跨到
           * 上一个 range / 空洞。战斗中堆里 dtFixed 特征命中很多，
           * 靠近 range 边界的命中并不罕见 —— 这正是之前会闪退的地方。
           * 注意：Frida 的 compare() 只返回 -1/0/1（不是地址差值），
           * 故用 base+off+8 与 hit 做大小比较，不依赖数值转换。 */
          if (r.base.add(spec.off + 8).compare(hits[j].address) > 0) continue;
          cand = hits[j].address.sub(spec.off);
        }
        catch (e) { continue; }
        scan.hits += 1;
        if (!bmLooksValid(cand) || !bmUsable(cand)) continue;
        /* v3.8 关键：静态字段合法只说明「像 BM」，不说明「是这一场的 BM」。
         * 已结束战斗的对象字段全部定格但仍合法，必须再证明它还在动。
         * 黑名单里的地址直接跳过（il2cpp 复用同一地址时等 TTL 过期再验）。 */
        var key = String(cand);
        var denied = bmDeny[key];
        if (denied && denied.exp > Date.now()) {
          /* v3.8：同一地址被 il2cpp 复用给新一场战斗时，签名会变。
           * 只有「签名还跟被否决时一模一样」才跳过 —— 否则立即解除拉黑，
           * 避免新一场正好落回旧地址时白等 5s/20s（日志里就那两个地址在复用）。 */
          if (denied.sig && sigOf(cand) !== denied.sig) delete bmDeny[key];
          else continue;
        }
        if (pend !== null) continue;                     /* 已有候选在验证中 */
        var vmax = toNum(scanCfg().verify_max_per_round || 12);
        if (vmax < 1) vmax = 12;
        if (scan.verifyTried >= vmax) continue;           /* 本轮额度用尽，下一轮再来 */
        startVerify(cand, "zero-hook scan (" + spec.pat + " -0x" + spec.off.toString(16) + ")");
        return;                                          /* 暂停扫描，等 pollOnce 判定 */
      }
    } catch (e) {
      /* 该 range 在扫描中失效/不可读时跳过（纯只读不会伤到游戏）。
       * 但 pattern 被 Frida 拒绝必须显式告警 —— 否则「静默扫不到」会被
       * 误判成「游戏没进战斗」，掩盖配置错误。 */
      if (!scan.patErrWarned && /invalid match pattern/i.test(String(e && e.message))) {
        scan.patErrWarned = true;
        send({ type: "probe:error", msg: "scan pattern REJECTED: " + spec.pat +
               " (" + e.message + "). Frida 17 requires concrete first/last byte " +
               "(no leading/trailing ??). Fix capture.bm_scan.dt_patterns." });
      }
    }
  }
  setTimeout(scanStep, 0);                 /* 让出线程，下一块 */
}

function startScanRound() {
  if (scan.timer !== null) { try { clearTimeout(scan.timer); } catch (e) {} scan.timer = null; }
  if (state.detached || state.bm || bmAcquire() !== "scan" || scan.active) return;
  scan.active = true;
  scan.verifyTried = 0;
  scan.ranges = collectScanRanges();
  scan.idx = 0;
  if (scan.round === 0) {
    send({ type: "probe:info",
           msg: "MODE=poll ZERO-HOOK: bm_acquire=scan, read-only memory scan ranges=" +
                scan.ranges.length + "; NO inline hook will be installed " +
                "(SAFE to start while a battle is already running)" });
  }
  scanStep();
}

function probeDetach() {
  if (probe.timer !== null) { try { clearTimeout(probe.timer); } catch (e) {} probe.timer = null; }
  if (probe.listener !== null) {
    try { probe.listener.detach(); } catch (e) {}
    probe.listener = null;
  }
}

function probeAttach() {
  if (bmAcquire() !== "hook") return;      /* v3.6 硬闸：默认永不安装 inline hook */
  if (state.detached || state.bm || probe.listener || !probe.addr) return;
  try {
    probe.listener = Interceptor.attach(probe.addr, {
      onEnter: function (args) {
        if (state.detached || state.bm) return;
        var bm = null;
        try { bm = resolveBm(this.context, args, probe.src); } catch (e) {}
        if (!bm) return;
        state.bm = bm;
        state.bmFrom = probe.desc;
        state.lastFrameAt = Date.now();
        notifyBmChange(bm, "one-shot hook (opt-in)");
        if (probe.retryTimer !== null) { try { clearInterval(probe.retryTimer); } catch (e) {} probe.retryTimer = null; }
        /* 在回调栈外再 detach，避免在当前 trampoline 上 revert 自身 */
        setTimeout(function () {
          probeDetach();
          try {
            send({ type: "probe:info",
                   msg: "BM captured @ " + bm + " [" + probe.desc + "] -> one-shot probe hook DETACHED; running HOOK-FREE poll" });
          } catch (e) {}
        }, 0);
      }
    });
    var win = toNum((cfgCap().bm_probe || {}).window_ms || 1500);
    if (win < 200) win = 1500;
    probe.timer = setTimeout(function () { probeDetach(); }, win);
  } catch (e) {
    probeDetach();
    if (state.errors++ < 3) {
      send({ type: "probe:error", msg: "one-shot bm probe attach FAIL: " + e.message });
    }
  }
}

function startProbeLoop() {
  /* v3.6 硬闸：非 hook 策略绝不挂任何 Interceptor（防止任何遗留路径误触）。 */
  if (bmAcquire() !== "hook") return;
  /* 每 retryMs 尝试挂一个短窗口的一次性 hook；取到 bm 后循环仍会跳过 */
  var retry = toNum((cfgCap().bm_probe || {}).retry_ms || 2000);
  if (retry < 200) retry = 2000;
  probeAttach();
  probe.retryTimer = setInterval(function () {
    if (state.detached) return;
    if (!state.bm) probeAttach();
  }, retry);
}

function releaseBm(reason) {
  if (state.bm) state.prevBm = String(state.bm);
  state.bm = null;
  bmSpan = null;
  pend = null;
  /* v3.8：每类帧号历史必须一起清（只清 lastFrame 不够，sample() 里还有
   * state.kinds[kind].lastF，跨对象相减会得到 -66 / +66 这种假增量）。 */
  wipeFrameHistory();
  state.lastFrameAt = Date.now();       /* 重取期间不重复触发停滞判定 */
  state.lastRest = null;
  state.stallWarned = false;
  state.reacquiring = true;
  state.reacquireRounds = 0;
  bmCache.s = null;
  bmCache.ok = false;
  state.bmLost += 1;
  if (state.bmLost <= 5) {
    send({ type: "probe:info",
           msg: "BM released (" + reason + "); re-acquiring by read-only scan (zero inline hooks). " +
                "Frame baseline will be reset after re-capture." });
  }
  if (!state.detached) {
    if (bmAcquire() === "hook") {
      /* v4.0：hook 常驻不动 —— 不需要任何重取动作，等下一次被调用即可。 */
    } else if (typeof scan !== "undefined") {
      /* scan 模式（legacy）：绝不挂 inline hook，只重启只读扫描。 */
      if (scan.timer !== null) { try { clearTimeout(scan.timer); } catch (e) {} scan.timer = null; }
      scan.active = false;
      setTimeout(startScanRound, 300);
    }
  }
}

function pollOnce() {
  if (state.detached || state.paused) return;
  /* v3.8：候选验证优先，期间不采样（只在战斗切换的 0.7s 内发生）。 */
  if (pend !== null) { verifyTick(); return; }
  var cap = cfgCap();
  if (!state.bm) {
    if (!state.waitWarned) {
      state.waitWarned = true;
      send({ type: "probe:info",
             msg: "waiting for BM / battle. " +
                  (bmAcquire() === "scan"
                     ? "locating bm by read-only memory scan (legacy opt-in)."
                     : "passive hooks are armed; BM arrives on the next battle Update (pcrtool scheme).") });
    }
    /* scan 模式（legacy）扫描循环异常中断时的兜底；hook 模式什么都不做，
     * 因为 hook 一直挂着，进战斗自然就会送来 bm。 */
    if (bmAcquire() === "scan" && typeof scan !== "undefined" &&
        !scan.active && scan.timer === null) startScanRound();
    return;
  }
  if (!bmUsable(state.bm)) {
    if (bmAcquire() === "hook") {
      /* v4.0：hook 模式不需要重取 —— 下一帧 update / setRestTime 会把活对象再送一次。
       * 这里只清空，避免继续读已 unmapped 的地址。 */
      state.bm = null;
      state.lastRest = null;
      bmCache.s = null;
      bmCache.ok = false;
      wipeFrameHistory();
      return;
    }
    releaseBm("bm_unmapped");
    return;
  }

  /* v3.7 现象 B 修复：bm 是「每场战斗重建」的堆对象，不是进程级单例。
   * 旧实现一旦捕获就永久缓存，只在地址 unmapped 时才重取；进战斗前扫到的
   * 对象在进战斗后往往仍映射可读但内容不再更新 -> 帧号永远冻结。
   * 这里周期性做【纯只读】复核：
   *   a) 字段不再像 BM（战斗切换 / 对象被回收复用）-> 立即重取；
   *   b) 帧号长期完全不推进（UB 演出一般 <8s，不会误触）-> 重取。
   * 两条路径都只重启零 hook 只读扫描，不 patch / 不写游戏代码。 */
  var nowV = Date.now();
  var validateMs = toNum(cfgCap().bm_validate_ms || 500);
  if (validateMs < 100) validateMs = 500;
  if (nowV - state.lastValidateAt >= validateMs) {
    state.lastValidateAt = nowV;
    var stallMs = toNum(cfgCap().bm_stall_ms || 8000);
    if (bmAcquire() === "hook") {
      /* v4.0：hook 模式下 bm 一定是「正在执行那次调用」的对象，不必再猜活性。
       * 帧号长时间不动只说明这仗已经打完（update 不再被调），保留 bm 等下一场；
       * 绝不 release、绝不重启扫描 —— 那正是 v3.6~v3.9 的闪退来源。 */
      if (stallMs > 0 && state.lastFrameAt && nowV - state.lastFrameAt > stallMs) {
        if (!state.stallWarned) {
          state.stallWarned = true;
          send({ type: "probe:info",
                 msg: "frames frozen " + (nowV - state.lastFrameAt) + "ms -> battle ended. " +
                      "BM kept; the next battle's Update will hand over the new object automatically." });
        }
      } else if (state.lastFrameAt && nowV - state.lastFrameAt <= stallMs) {
        state.stallWarned = false;
      }
    } else {
      /* v3.8（scan 模式，legacy）：结构性守卫 + 字段校验 + 停滞重取 */
      if (!spanOk(state.bm)) {
        releaseBm("bm_span_changed (heap freed / remapped)");
        return;
      }
      if (!bmLooksValid(state.bm)) {
        releaseBm("bm_invalid (battle switched?)");
        return;
      }
      if (stallMs > 0 && state.lastFrameAt &&
          nowV - state.lastFrameAt > stallMs) {
        releaseBm("frame counter stalled " + (nowV - state.lastFrameAt) +
                  "ms (battle switched / no battle running?)");
        return;
      }
    }
  }

  /* v4.0：同一地址被新一场战斗复用（il2cpp 常复用同一堆块）—— hook 送来的指针
   * 相等，只能靠「剩余时间往上跳」识别（正常播放时它单调下降）。必须在【本轮
   * 采样之前】判定，否则本轮第一类帧会拿上一场的帧号做差（出现 -255 这种假增量）。
   * 只在 hook 模式做；scan 模式有自己的 release / reacquire 口径。 */
  if (bmAcquire() === "hook") {
    var lh = (CONFIG.hooks || {}).logic;
    var restOff = toNum((lh && lh.read && lh.read.restTime) || "0x1f8");
    var restNow = null;
    try { restNow = state.bm.add(restOff).readFloat(); } catch (e) { restNow = null; }
    if (typeof restNow === "number" && isFinite(restNow)) {
      var pr = state.lastRest;
      if (pr !== null && restNow - pr > 1.0) {
        wipeFrameHistory();
        state.stallWarned = false;
        notifyBmChange(state.bm, "rest time jumped up +" + (restNow - pr).toFixed(2) +
                                  "s -> new battle (same BM address)");
        send({ type: "probe:info",
               msg: "new battle on the same BM address (rest " + pr.toFixed(2) + " -> " +
                    restNow.toFixed(2) + "); frame baseline reset" });
      }
      state.lastRest = restNow;
    }
  }

  var hooks = CONFIG.hooks || {};
  var pollMs = toNum(cap.poll_ms || 5);
  var hookDesc = "poll@" + pollMs + "ms bm=" + (state.bmFrom || "manual");

  Object.keys(hooks).forEach(function (kind) {
    var h = hooks[kind];
    if (!h || !h.enable) return;
    var label = h.label || kind.toUpperCase();
    var spec = h.read || { kind: "counter" };
    var rk = String(spec.kind || "counter").toLowerCase();

    /* counter：没有帧号可比，按固定间隔记一次「轮询存活」样本，用于确认
     * bm 是否可用（此时 frame=null，只体现触发序列与时间）。 */
    if (rk === "counter") {
      var lastC = state.lastCounter[kind] || 0;
      var nowC = Date.now();
      if (nowC - lastC < 1000) return;
      state.lastCounter[kind] = nowC;
      try { sample(kind, label, state.bm, hookDesc, spec, null); } catch (e) {}
      return;
    }

    var r;
    try { r = readFrame(state.bm, spec); }
    catch (e) {
      releaseBm("read_exception:" + e.message);
      return;
    }
    if (r.frame === null) return;

    if (state.lastFrame[kind] === r.frame) return;   /* 帧号未变 → 不是一次新触发 */
    state.lastFrame[kind] = r.frame;
    state.lastFrameAt = Date.now();
    try { sample(kind, label, state.bm, hookDesc, spec, null); }
    catch (e) {
      if (state.errors++ < 5) send({ type: "probe:error", msg: kind + " poll sample error: " + e.message });
    }
  });
}

/* ---------------- v4.0：常驻被动 hook 取址（pcrtool 同源） ----------------
 * 与 pcrtool worker/js/*.js 完全一致的取址方式：
 *   render: Interceptor.attach(il2cpp+0x4985242)  onEnter(args) bm = args[0]
 *   logic : Interceptor.attach(il2cpp+0x4bc1fce)  onEnter       bm = ctx.rdi->[+0x160]
 * 两个 hook 都是【被动】的：只读参数、只做指针赋值，不改游戏任何指令语义，
 * 不在热路径 send/分配。bm 由正在执行的那次调用直接给出，所以：
 *   - 一定是「当前这一场」的活对象，不存在死对象/乒乓/黑名单问题；
 *   - 战斗切换时新 BM 自己送上门，不需要重取；
 *   - 战斗外启动：等 update / setRestTime 第一次被调到时自然捕获（进战斗即到）。
 * 热路径唯一的开销是「指针相等早退」，每帧纳秒级。 */
var hookAcq = { installed: false, n: 0, adoptN: 0, kinds: {}, tries: 0, done: false };

/* 读某个样本类型 read spec 里的字段偏移（缺省回退） */
function hookReadOff(kind, field, dflt) {
  var h = (CONFIG.hooks || {})[kind] || {};
  var v = h.read ? h.read[field] : null;
  if (v === undefined || v === null || v === "") return toNum(dflt);
  return toNum(v);
}

/* 换对象时才跑的轻量合理性检查（每场战斗一次，不在每帧） */
function plausibleBm(bm) {
  if (!bmUsable(bm)) return false;
  var dtOff = hookReadOff("logic", "dtFixed", "0x2a8");
  var irOff = hookReadOff("logic", "startRemainTime", "0x17c");
  if (!bmUsable(bm.add(dtOff))) return false;
  try {
    var dt = bm.add(dtOff).readFloat();
    if (!(dt > 0.001 && dt < 0.1)) return false;        /* dtFixed ≈ 1/60 */
    var ir = bm.add(irOff).readFloat();
    if (!(ir >= 0 && ir < 10000)) return false;         /* startRemainTime */
    return true;
  } catch (e) { return false; }
}

function adoptBm(bm, why) {
  var prev = state.bm ? String(state.bm) : (state.lastCapturedBm || null);
  var same = (prev !== null && prev === String(bm));
  state.bm = bm;
  state.bmFrom = "hook:" + why;
  state.bmLost = 0;
  state.reacquiring = false;
  state.reacquireRounds = 0;
  state.waitWarned = false;
  state.lastFrameAt = Date.now();
  state.lastValidateAt = Date.now();
  state.lastRest = null;
  state.stallWarned = false;
  bmCache.s = null;
  bmCache.ok = false;
  bmSpan = spanOf(bm);
  wipeFrameHistory();                                  /* 跨对象相减会产生假增量 */
  hookAcq.adoptN += 1;
  notifyBmChange(bm, same
    ? "same address, new battle (via " + why + " hook)"
    : "new BM (via " + why + " hook)");
  send({ type: "probe:info",
         msg: "BM " + (same ? "re-captured" : "captured") + " @ " + bm +
              " via " + why + " hook (live object of the running battle; no scan, no blacklist)" });
}

/* v4.0：每条 hook 的 onEnter 必须各自绑定自己的 bm_source。
 * 不能用 for 循环里的 var 直接闭包 —— var 只有一个绑定，两个 onEnter 会共享
 * 最后一次赋的值（render 于是按 logic 的 +0x160 解引用，永远取不到 bm）。
 * 这里用工厂函数把 bmSrc 复制成参数。 */
function makeBmOnEnter(kind, bmSrc) {
  var lastSrc = null;          /* 上一次取址的「来源指针」（self / arg0） */
  var deref = (bmSrc.deref === undefined || bmSrc.deref === null || bmSrc.deref === "")
    ? null : toNum(bmSrc.deref);
  var srcKind = String(bmSrc.kind || "arg").toLowerCase();

  return function (args) {
    if (state.detached) return;

    /* ---- 热路径：每帧都走这里，尽量只做「读一个寄存器 + 比一个指针」 ---- */
    var p = null;
    try {
      if (srcKind === "arg") p = args[toNum(bmSrc.index)];
      else if (srcKind === "reg") p = (this.context ? this.context[bmSrc.reg] : null);
      else if (srcKind === "absolute") p = ptr(toNum(bmSrc.value));
    } catch (e) { return; }
    if (!p || p.isNull()) return;

    var s = null;
    try { s = p.toString(); } catch (e) { return; }

    /* 同源（同一具 self / 同一个 arg0）时跳过映射表查询；只有「换了来源」
     * 才查一次 Process.findRangeByAddress，避免每帧扫 maps。 */
    if (s !== lastSrc) {
      if (!isMapped(p)) return;
      lastSrc = s;
    }

    var bm = null;
    try {
      bm = (deref === null) ? p : p.add(deref).readPointer();
    } catch (e) { lastSrc = null; return; }
    if (!bm || bm.isNull()) { lastSrc = null; return; }

    /* 与当前 bm 相同 -> 立刻返回（一场战斗里的常态，约每秒 60 次） */
    if (state.bm !== null) {
      var eq = false;
      try { eq = state.bm.equals(bm); } catch (e) { eq = false; }
      if (eq) return;
    }

    /* ---- 换对象（每场战斗一次）：才做映射校验 + 字段合理性检查 ---- */
    if (!bmUsable(bm) || !plausibleBm(bm)) { lastSrc = null; return; }
    adoptBm(bm, kind);
  };
}

function startHookAcquire(mod) {
  if (hookAcq.done) return;
  var hooks = CONFIG.hooks || {};
  var kinds = Object.keys(hooks);
  var target = 0, got = 0;
  for (var i = 0; i < kinds.length; i++) {
    var kind = kinds[i], h = hooks[kind];
    if (!h || !h.enable) continue;
    if (!h.at) continue;      /* v0.4.3：只用于轮询读取的样本类型，无需 hook */
    target += 1;
    if (hookAcq.kinds[kind]) { got += 1; continue; }      /* 已在上一轮装好 */
    var res;
    try { res = resolveHookAddress(mod, h.at || {}); }
    catch (e) { res = { addr: null, desc: "resolve exception: " + e.message }; }
    if (!res.addr) {
      send({ type: "probe:error", msg: "bm hook '" + kind + "' address FAIL: " + res.desc });
      continue;
    }
    var bmSrc = h.bm_source || { kind: "arg", index: 0 };
    try {
      var L = Interceptor.attach(res.addr, {
        onEnter: makeBmOnEnter(kind, bmSrc)
      });
      listeners.push(L);
      hookAcq.kinds[kind] = true;
      hookAcq.n += 1;
      got += 1;
      send({ type: "probe:info",
             msg: "bm-acquire hook '" + kind + "' @ " + res.addr + " [" + res.desc + "] " +
                  "bm=" + JSON.stringify(bmSrc) + "  (passive / read-only)" });
    } catch (e) {
      send({ type: "probe:error",
             msg: "bm hook '" + kind + "' attach FAIL @ " + res.addr + ": " + e.message });
    }
  }

  /* v4.1：一个都没挂上 = 这一轮等于没在采集（进战斗也永远读不到帧）。
   * 常见于「模块刚加载、基址还在变」或「游戏版本更新导致 RVA 变了」。
   * 前者用最新基址重试能救回来；后者重试 4 次后明确报 RVA 失配。 */
  if (got === 0) {
    hookAcq.tries += 1;
    if (hookAcq.tries <= 3) {
      send({ type: "probe:error",
             msg: "bm hooks 一个都没挂上（第 " + hookAcq.tries + " 次）；1s 后用最新模块基址重试" });
      setTimeout(function () {
        if (state.detached || hookAcq.done) return;
        var t = CONFIG.target || {};
        var m2 = findModule(t.module || "libil2cpp.so");
        if (m2) startHookAcquire(m2);
      }, 1000);
    } else {
      send({ type: "probe:error",
             msg: "bm hooks 连续 4 轮挂载失败：RVA 可能已随游戏版本变化，" +
                  "请核对 hooks.render.at / hooks.logic.at（当前 module=" + mod.base + "）" });
    }
    return;
  }

  hookAcq.installed = true;
  hookAcq.done = (got === target);
  send({ type: "probe:info",
         msg: "HOOK-BM ready: " + hookAcq.n + " passive hook(s), zero writes, zero memory scan. " +
              "Waiting for a battle (BM appears on the first Update / SetRestTime call)." });
}

function startPollMode(mod) {
  var cap = cfgCap();
  var manual = cap.bm_address;
  var bp = cap.bm_probe || {};

  send({ type: "probe:info",
         msg: "MODE=poll HOOK-BM (v4.1, same scheme as pcrtool): bm comes from a passive " +
              "Interceptor on the running battle object. No memory scan, no writes. " +
              "bm_acquire=" + bmAcquire() + " | poll_ms=" + toNum(cap.poll_ms || 5) });

  if (manual) {
    state.bm = ptr(toNum(manual));
    state.bmFrom = "manual " + manual;
    send({ type: "probe:info", msg: "BM set manually @ " + state.bm + " -> no hook needed" });
  } else if (bmAcquire() === "hook") {
    /* v4.0 默认：与 pcrtool 完全一致的常驻被动 hook 取址。
     * 战斗外 / 战斗内启动都安全：只 patch 两个入口的 prologue 各一次，
     * 之后热路径仅是「指针相等就 return」。 */
    startHookAcquire(mod);
  } else {
    /* v3.6 默认：全程零 inline hook，bm 由只读内存扫描定位。 */
    startScanRound();
  }

  var pollMs = toNum(cap.poll_ms || 5);
  if (pollMs < 1) pollMs = 5;
  pollTimer = setInterval(pollOnce, pollMs);
  send({ type: "probe:info",
         msg: "READY (poll). Enter a battle; samples are emitted on frame-number changes. " +
              "Stop with Ctrl+C / auto-stop." });
}

/* ---------------- mode=hook：v2 两路 Interceptor（供对照，非默认） ---------------- */

function installHooks(mod) {
  send({ type: "probe:info",
         msg: "MODE=hook (legacy): two long-lived Interceptor hooks will be installed. " +
              "Closing the console window with X can crash the game; use Ctrl+C / auto-stop." });

  var hooks = CONFIG.hooks || {};
  Object.keys(hooks).forEach(function (kind) {
    var h = hooks[kind];
    if (!h || !h.enable) return;
    var label = h.label || kind.toUpperCase();
    var res;
    try { res = resolveHookAddress(mod, h.at || {}); }
    catch (e) { res = { addr: null, desc: "resolve exception: " + e.message }; }
    if (!res.addr) {
      send({ type: "probe:error", msg: "hook '" + kind + "' address FAIL: " + res.desc });
      return;
    }

    var readSpec = h.read || { kind: "counter" };
    var bmSrc = h.bm_source || { kind: "arg", index: 0 };
    var hookDesc = res.desc;

    try {
      var L = Interceptor.attach(res.addr, {
        onEnter: function (args) {
          if (state.paused || state.detached) return;
          var bm = null, err = null;
          try { bm = resolveBm(this.context, args, bmSrc); }
          catch (e) { err = "bm_exception:" + e.message; }
          if (!bm && !err) err = "bm_null";
          try { sample(kind, label, bm, hookDesc, readSpec, err); }
          catch (e) {
            state.errors += 1;
            if (state.errors <= 5) {
              send({ type: "probe:error", msg: kind + " sample error: " + e.message });
            }
          }
        }
      });
      listeners.push(L);
      send({
        type: "probe:info",
        msg: "hook '" + kind + "' (" + label + ") @ " + res.addr + " [" + res.desc +
             "] read=" + readSpec.kind + " bm=" + JSON.stringify(bmSrc)
      });
    } catch (e) {
      send({ type: "probe:error", msg: "hook '" + kind + "' attach FAIL @ " + res.addr + ": " + e.message });
    }
  });

  send({
    type: "probe:info",
    msg: "READY - listeners=" + listeners.length + "; enter a battle. " +
         "Stop with Ctrl+C (agent detaches hooks before unload)."
  });
}

/* ---------------- 启动 ---------------- */

var waited = 0;
var warned = false;
var warned2 = false;

function boot() {
  if (state.detached) return;
  var t = CONFIG.target || {};
  var modName = t.module || "libil2cpp.so";
  var waitMs = toNum(t.module_wait_ms || 0);
  var mod = findModule(modName);

  if (!mod) {
    if (waited < waitMs) {
      if (!warned) {
        warned = true;
        send({ type: "probe:info", msg: "module '" + modName + "' not loaded yet, waiting up to " + waitMs + "ms ..." });
      }
      waited += 200;
      setTimeout(boot, 200);
      return;
    }
    /* v3.6：模块尚未加载时不要放弃。游戏可能还在启动 / 加载 Unity，
     * 也可能用户按推荐用法「进入战斗前」就启动了采集。保留一次诊断输出，
     * 然后改为 1s 低频持续等待；全程纯只读、零 hook，模块一加载即自动扫描。 */
    if (!warned2) {
      warned2 = true;
      send({ type: "probe:error", msg: "module '" + modName + "' NOT FOUND after " + waitMs +
             "ms; keep waiting at 1s interval (zero hooks). " +
             "If the module name is wrong, fix target.module. Loaded modules:" });
      try {
        var ms = Process.enumerateModules();
        for (var i = 0; i < ms.length && i < 40; i++) {
          send({ type: "probe:info", msg: "  loaded: " + ms[i].name + " @ " + ms[i].base });
        }
      } catch (e) {}
    }
    setTimeout(boot, 1000);
    return;
  }

  send({
    type: "probe:info",
    msg: "module=" + modName + " base=" + mod.base + " size=" + mod.size +
         " arch=" + Process.arch + " pid=" + Process.id
  });

  if (capMode() === "hook") installHooks(mod);
  else startPollMode(mod);
}

boot();
