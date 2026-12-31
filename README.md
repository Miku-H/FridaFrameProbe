# FridaFrameProbe

> 通过 Frida 被动 hook 读取《公主连结 Re:Dive》战斗（模拟器）的**渲染帧 / 逻辑帧 / 剩余时间**，Win64 图形界面 + 命令行双形态。

当前版本：**v0.5.0**　·　Windows x64

---

## 下载（开箱即用，无需安装环境）

**[FridaFrameProbe_v0.5.0_win64.7z](https://github.com/Miku-H/FridaFrameProbe/releases/download/v0.5.0/FridaFrameProbe_v0.5.0_win64.7z)**　（约 68.1 MB）


解压到任意目录 → 双击 `FridaFrameProbe.exe`。包内已含 Python 3.14、tkinter、frida Python 绑定（`frida 17.18.0`）、adb 与设备侧 frida-server（`runtime/frida/huabanxie-server`），无需另装任何东西；并随包附带 `LICENSE`、`THIRD_PARTY_NOTICES.md` 与 `LICENSES/`。

- 主包 SHA-256：`85b40ca1b1d9b0ee99650a975d8c8adbd4989963d02de847432bd6619965fc54`

> 发布包体积较大（含运行时），因此只挂在 [Releases](https://github.com/Miku-H/FridaFrameProbe/releases) 上，**不进入 git 历史**；本仓库只保存源码。全部版本见 Releases 页。
>
> 0.5.0 起不再内置 Node.js 与 `node_modules/`（采集宿主改为纯 Python）；设备侧 frida-server 随主包附带，整包体积较 0.4.3 明显缩小。

---

## 这是什么

一个只读的帧探针。它在模拟器里的游戏进程中挂一个**被动** Interceptor（`Elements.Battle.BattleManager.Update`，按 il2cpp 方法名解析地址），从战斗管理器对象（BattleManager，下称 `bm`）上取三个字段：

| 读数 | 含义 | 取值方式 |
|---|---|---|
| `decFrame` | 累计渲染帧 | `*(bm + 0x1e4) ^ *(bm + 0x1e0)` |
| `actFrame` | 反推逻辑帧 | `round((init_rest - rest) / dtFixed)` |
| `restTime` | 剩余时间（秒） | `*(bm + 0x1f8)` |

0.4.3 起界面精简为「三个大数字读数 + 模拟器连接 + 控制按钮 + 日志区」，
换算面板（L_exact / L_dll / L_render / gap）与 Δ/速率/seq/bm 辅助行已移除。
0.5.0 新增 **Mini 窗口**：标题栏右侧【Mini 窗口】进入，只保留三个读数 + 置顶 + 纵向/横向布局切换 + 【返回主窗口】。

> `decFrame` 与 `actFrame` 是两个不同计数器、基数不同，**绝对值不可直接比较**；打轴用 `actFrame`。

## 特性

- **被动取址**：一个常驻 Interceptor 只读参数、只做指针赋值，不改写任何游戏指令语义，也不写游戏内存；地址按 il2cpp 方法名动态解析，不再写死 RVA。
- **不扫内存**：没有 `Memory.scanSync`，也不遍历 `rw-` 大块 —— 早期的全堆扫描会饿死 Unity 主线程（实测 `Skipped 57~60 frames!`）并导致进程被系统清理。
- **热路径极轻**：同一 `self` / `arg0` 时只做一次指针比较就返回；映射表查询仅在「来源变了」时做一次；每帧不 `send`、不读浮点、不分配对象。
- **多场连打**：一场结束后帧号停住并等待下一场，进战斗自动重新捕获，无需点停止。
- **Mini 小窗**：只留两个帧 + 时间三个读数，可置顶、可切换纵向/横向布局，读数与主窗口实时同步。
- **自带运行时**：发布版内含 Python 3.14、tkinter、frida Python 绑定、adb；无需另装环境（设备侧 frida-server 随包附带）。
- **不打断 pcrtool**：不抢占已存在的 `tcp:1234` 转发，不重启已在运行的 frida-server，不 `adb root`。

## 源码结构

```
frida_frame_probe_ui.py      图形界面（tkinter）：模拟器检测、启动/停止采集、三个读数、Mini 窗口
frida_frame_probe_host.py    采集宿主（纯 Python + frida 绑定）：拉起 frida、注入 agent、解析样本并输出
emulator_adb.py              模拟器与 adb 探测：MuMu / 雷电 / 蓝叠等实例枚举、PID 与端口映射、frida-server 拉起
frida_frame_probe.js         注入游戏进程的 agent 脚本（il2cpp 方法名解析 + 被动 hook + 字段读取）
probe_config.json            配置：hook 取址（il2cpp 方法名）、字段偏移、轮询间隔、frida 端口、设备侧路径
run_probe.bat                命令行启动（开发用，py -3.14 + frida pip 绑定）
run_probe_ui.bat             图形界面启动（开发用）
使用说明.txt                  完整使用与排障说明
更新日志.txt                  版本历史
```

> `frida_frame_probe.mjs` 为 0.4.x 及以前的 Node 宿主，0.5.0 起已被 `frida_frame_probe_host.py` 取代，发布包不再包含。

## 快速开始（发布版）

1. 启动模拟器并打开《公主连结》。
2. 程序里点【刷新】检测模拟器 PID → 下拉选一个 → 点【连接模拟器】，状态变绿「✓」。
3. 点【启动采集】。日志先出现「[准备] 检查设备侧 frida-server…」，未运行会自动拉起。
4. 进战斗即自动捕获。结束采集点【停止】，看到「已停止 · exit 0」后关窗即可。

战斗中也可以直接启动采集（被动 hook 常驻，立即捕获当前对象）；进战斗前启动则等第一场 Update 自动捕获。

> 若提示「本机缺少 runtime/frida/huabanxie-server」：确认主包已完整解压（`runtime/frida/huabanxie-server` 随包提供）。

## 从源码运行（开发）

设备侧前提：模拟器已 root，且 frida-server 监听 `0.0.0.0:1234`（端口见 `probe_config.json` 的 `frida_port`）。

```bat
:: 图形界面
pyw -3.14 frida_frame_probe_ui.py

:: 命令行（无界面，按 Q 优雅停止）
py -3.14 frida_frame_probe_host.py --config probe_config.json --release
```

需要：Python 3.10+（tkinter）与 `pip install frida`（本项目按 `frida 17.18.0` 验证，版本需与设备侧 frida-server 匹配）、adb。发布版已将这些随包提供。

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
| `hooks.render.at` | `by: il2cpp` | 按 `ns/cls/method/argc` 解析函数地址（默认 `Elements.Battle.BattleManager.Update`）；也可改回 `by: offset` + `value` 固定地址 |
| `hooks.*.read` | 见文件 | 字段偏移：frameCount `0x1e0`、restTime `0x1f8`、startRemainTime `0x17c`、dtFixed `0x2a8` |
| `frida_port` | `1234` | 设备侧 frida-server 端口 |

## 常见状态

| 状态栏 | 含义 |
|---|---|
| 等待进入战斗（BM 未捕获） | 正常，hook 已挂好，等本场第一次 Update |
| 采集中 · 已被动监听 | 正常采集 |
| 本场已结束 · 等下一场 | 正常，进下一场自动重新捕获 |
| 未能启动 · 设备侧 frida-server 起不来 | 见 `使用说明.txt` 的【设备侧前提】 |

## 注意

- 所有地址与偏移均**针对特定游戏版本**（当前为 2026-12 更新后版本）；0.4.3 起 hook 地址按 il2cpp 方法名解析，游戏更新重编译不会失配；若字段兜底偏移变化，可参照 `BattleManager` 的 il2cpp 字段表修正 `hooks.*.read`。
- 本工具仅读取内存、不做任何写入，但请**仅在自有或授权环境中使用**，并自行遵守游戏服务条款与当地法律。
- 仓库不含发布版二进制、打包产物与设备侧 frida-server 二进制。

## 版本

见 [更新日志.txt](更新日志.txt)。版本号自 0.4.2 起统一为 `0.x.y` 体例（原 4.1 → 0.4.1）；最新 0.5.0 改用纯 Python 采集宿主、新增 Mini 窗口，并移除 Node.js 运行时（设备侧 frida-server 随主包附带）。

## 许可

本项目代码以 **MIT** 许可发布，全文见 [LICENSE](LICENSE)。

发布包内含的第三方组件（Frida Python 绑定、Python、Tcl/Tk、adb，以及随包的设备侧 frida-server）各自的许可与义务，见 **[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)**；协议全文在 [`LICENSES/`](LICENSES)。

关键一点：frida 采用 `LGPL-2.0 WITH WxWindows-exception-3.1`，该例外**允许以自有条款分发其二进制**，因此本项目可以保持 MIT，不会被要求整体开源。设备侧 frida-server（phantom-frida 构建）若做过修改，需按 LGPL-2.0 说明修改内容并可提供对应源码——详见第三方声明第二节。

## 渠道服支持

新版源码的 `target.package` 支持单个包名或非空数组。默认按 B 服、小米、华为、vivo、OPPO、九游、4399、MuMu、应用宝顺序查询当前模拟器，attach 使用首个正在运行的客户端。多个客户端同时运行时请调整顺序，或用 `--package` 指定。spawn 仅使用首项。旧版单字符串配置仍有效；不要将数组配置直接用于旧版 EXE。

包名参考 [GameServer.kt](https://github.com/nioehwrs/pcr-labyrinth-auto/blob/master/android/app/src/main/java/com/lmj/labyrinthauto/net/bilibili/GameServer.kt)。识别进程不代表各渠道战斗读帧均已验证。
