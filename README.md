# FridaFrameProbe

> 通过 Frida 被动 hook 读取《公主连结 Re:Dive》战斗（模拟器）的**渲染帧 / 逻辑帧 / 剩余时间**，Win64 图形界面 + 命令行双形态。

当前版本：**v0.4.2**　·　Windows x64

---

## 下载（开箱即用，无需安装环境）

**[FridaFrameProbe_v0.4.2_win64.7z](https://github.com/Miku-H/FridaFrameProbe/releases/download/v0.4.2/FridaFrameProbe_v0.4.2_win64.7z)**　（约 95 MB）

解压到任意目录 → 双击 `FridaFrameProbe.exe`。包内已含 Python 3.14、tkinter、Node.js、frida 原生模块、adb 与设备侧 frida-server，无需另装任何东西；并随包附带 `LICENSE`、`THIRD_PARTY_NOTICES.md` 与 `LICENSES/`。

SHA-256：`692eafc8eb37dcf651bd981e20fecf64c2f80c817e02560e016d2e9ef4c99d41`

> 发布包体积较大（含运行时），因此只挂在 [Releases](https://github.com/Miku-H/FridaFrameProbe/releases) 上，**不进入 git 历史**；本仓库只保存源码。全部版本见 Releases 页。

---

## 这是什么

一个只读的帧探针。它在模拟器里的游戏进程中挂两个**被动** Interceptor，从战斗管理器对象（BattleManager，下称 `bm`）上取三个字段：

| 读数 | 含义 | 取值方式 |
|---|---|---|
| `decFrame` | 累计渲染帧 | `*(bm + 0x1d4) ^ *(bm + 0x1d0)` |
| `actFrame` | 反推逻辑帧 | `round((init_rest - rest) / dtFixed)` |
| `restTime` | 剩余时间（秒） | `*(bm + 0x1e8)` |

界面里的换算面板同时给出四个对照值（口径与 AutoTimeline 一致）：

```
L_exact  = actFrame                [权威值，打轴用这个]
L_dll    = int(90 - rest) * 60     [整秒量化，仅作对照]
L_render = decFrame - delta0       [渲染帧按基准差对齐]
gap      = L_render - actFrame     [演出/暂停时会变大，此时只信 actFrame]
```

> `decFrame` 与 `actFrame` 是两个不同计数器、基数不同，**绝对值不可直接比较**；60 FPS 且逻辑未时停时 `L_render ≈ actFrame`。出现帧号倒退会记 `[GUARD]` 并作废换算基准。

## 特性

- **被动取址**：两个常驻 Interceptor 只读参数、只做指针赋值，不改写任何游戏指令语义，也不写游戏内存。
- **不扫内存**：没有 `Memory.scanSync`，也不遍历 `rw-` 大块 —— 早期的全堆扫描会饿死 Unity 主线程（实测 `Skipped 57~60 frames!`）并导致进程被系统清理。
- **热路径极轻**：同一 `self` / `arg0` 时只做一次指针比较就返回；映射表查询仅在「来源变了」时做一次；每帧不 `send`、不读浮点、不分配对象。
- **多场连打**：一场结束后帧号停住并等待下一场，进战斗自动重新捕获并重置换算基准，无需点停止。
- **自带运行时**：发布版内含 Python 3.14、tkinter、Node.js、frida 原生模块、adb 与设备侧 frida-server，无需另装环境。
- **不打断 pcrtool**：不抢占已存在的 `tcp:1234` 转发，不重启已在运行的 frida-server，不 `adb root`。

## 源码结构

```
frida_frame_probe_ui.py   图形界面（tkinter），负责模拟器检测、启动/停止采集、换算与显示
emulator_adb.py           模拟器与 adb 探测：MuMu / 雷电 / 蓝叠等实例枚举、PID 与端口映射
frida_frame_probe.mjs     采集宿主（Node），拉起 frida、注入 agent、解析样本并输出
frida_frame_probe.js      注入游戏进程的 agent 脚本（两个被动 hook + 字段读取）
probe_config.json         配置：hook RVA、轮询间隔、frida 端口、设备侧路径
run_probe.bat             命令行启动（开发用，需自行指定 node.exe 路径）
run_probe_ui.bat          图形界面启动（开发用）
使用说明.txt               完整使用与排障说明
更新日志.txt               版本历史
```

## 快速开始（发布版）

1. 启动模拟器并打开《公主连结》。
2. 程序里点【刷新】检测模拟器 PID → 下拉选一个 → 点【连接模拟器】，状态变绿「✓」。
3. 点【启动采集】。日志先出现「[准备] 检查设备侧 frida-server…」，未运行会自动拉起。
4. 进战斗即自动捕获。结束采集点【停止】，看到「已停止 · exit 0」后关窗即可。

**不要在战斗中启动采集** —— 请在进战斗前启动；战斗中启动可能错过本场。

## 从源码运行（开发）

设备侧前提：模拟器已 root，且 frida-server 监听 `0.0.0.0:1234`（端口见 `probe_config.json` 的 `frida_port`）。

```bat
:: 图形界面
python frida_frame_probe_ui.py

:: 命令行（无界面，按 Q 优雅停止）
node frida_frame_probe.mjs --config probe_config.json --release
```

需要：Python 3.10+（tkinter）、Node.js 18+、`npm i frida`（原生模块需与 frida-server 版本匹配）、adb。发布版已将这些全部随包提供。

手动部署设备侧（把 `<serial>` 换成实际地址，如 `127.0.0.1:16448`）：

```bat
adb connect <serial>
adb -s <serial> push huabanxie-server /data/local/tmp/huabanxie-base
adb -s <serial> shell chmod 755 /data/local/tmp/huabanxie-base
adb -s <serial> shell "su -c '/data/local/tmp/huabanxie-base -l 0.0.0.0:1234 -D'"
```

> 不要用 `adb root` 提权：它会重启 adbd 并清空现有 tcp 转发，正在使用 pcrtool 的会话会被打断。

## 可调参数（`probe_config.json`）

| 键 | 默认 | 说明 |
|---|---|---|
| `capture.bm_acquire` | `"hook"` | 被动 hook 取址（推荐）；`"scan"` 为旧的全堆扫描，仅排障用 |
| `capture.poll_ms` | `5` | 读字段间隔；120/180 FPS 可调到 2~3 |
| `capture.bm_validate_ms` | `500` | `bm` 复核节拍 |
| `capture.bm_stall_ms` | `8000` | 帧号停滞多久判定「本场结束」 |
| `hooks.render.at` / `hooks.render.self` | — | 两个 hook 的 RVA 与取址方式，**游戏版本更新后改这里** |
| `frida_port` | `1234` | 设备侧 frida-server 端口 |

## 常见状态

| 状态栏 | 含义 |
|---|---|
| 等待进入战斗（BM 未捕获） | 正常，hook 已挂好，等本场第一次 Update |
| 采集中 · 已被动监听 | 正常采集 |
| 本场已结束 · 等下一场 | 正常，进下一场自动重新捕获 |
| 未能启动 · 设备侧 frida-server 起不来 | 见 `使用说明.txt` 的【设备侧前提】 |

## 注意

- 所有地址与偏移均**针对特定游戏版本**；游戏更新后需按新版本修正 `hooks.*` 的 RVA。
- 本工具仅读取内存、不做任何写入，但请**仅在自有或授权环境中使用**，并自行遵守游戏服务条款与当地法律。
- 仓库不含发布版二进制、打包产物与设备侧 frida-server 二进制。

## 版本

见 [更新日志.txt](更新日志.txt)。版本号自 0.4.2 起统一为 `0.x.y` 体例（原 4.1 → 0.4.1）。

## 许可

本项目代码以 **MIT** 许可发布，全文见 [LICENSE](LICENSE)。

发布包内含的第三方组件（Frida、Node.js、Python、Tcl/Tk、adb 及若干 npm 依赖）各自的许可与义务，见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**；协议全文在 [`LICENSES/`](LICENSES)。

关键一点：frida 采用 `LGPL-2.0 WITH WxWindows-exception-3.1`，该例外**允许以自有条款分发其二进制**，因此本项目可以保持 MIT，不会被要求整体开源。设备侧 frida-server 若做过修改，需按 LGPL-2.0 说明修改内容并可提供对应源码——详见第三方声明第二节。

