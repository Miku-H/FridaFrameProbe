# 第三方组件与许可（Third-Party Notices）

本文件记录 FridaFrameProbe 源码与**发布包**中所含第三方组件的许可溯源结果。结论基于发布包内实际文件的声明（`package.json` / 二进制字符串）与上游协议原文，不依赖记忆。

> 本文件是合规记录，不构成法律意见。若要将本项目用于商业分发，请就 LGPL 相关义务自行复核或咨询律师。

## 一、本项目的许可

本项目**自身代码**（`frida_frame_probe_ui.py`、`emulator_adb.py`、`frida_frame_probe.mjs`、`frida_frame_probe.js` 等）以 **MIT** 许可发布，全文见 [LICENSE](LICENSE)。

之所以可以用 MIT：所依赖的 frida 采用 `LGPL-2.0 WITH WxWindows-exception-3.1`，该例外**明确允许以自有条款分发二进制**（见下文第二节），因此不存在「必须整体 GPL」的传染问题。

## 二、随发布包分发的组件

| 组件 | 版本 | 许可 | 在包内的位置 |
|---|---|---|---|
| **Frida**（frida-node 原生模块 + 设备侧 server） | 17.18.0 | `LGPL-2.0 WITH WxWindows-exception-3.1` | `runtime/node_modules/frida/`（`frida_binding.node`）<br>`runtime/frida/huabanxie-server`（设备侧，ELF aarch64） |
| **Node.js** | v26.13.0 | MIT | `runtime/node/node.exe` |
| **Python** | 3.14 | PSF-2.0 | `_internal/python314.dll` |
| **Tcl/Tk** | 9.0 | Tcl/Tk License（BSD 风格） | `_internal/tcl90.dll`、`_internal/tcl9tk90.dll`、`_internal/_tkinter.pyd` |
| **Android SDK Platform-Tools**（adb） | 36.0.0（`1.0.41`） | Apache-2.0 | `runtime/adb/adb.exe` 及其 DLL |

### frida 的许可义务（唯一需要注意的一项）

`frida` 的 `package.json` 声明为 `LGPL-2.0 WITH WxWindows-exception-3.1`。该例外第 2 条原文：

> The exception is that you may use, copy, link, modify and distribute under your own terms, binary object code versions of works based on the Library.

即：**可以按你自己的条款分发 frida 的二进制形式**，这也是本项目能用 MIT 的前提。实践中仍建议（本项目已做到）：

1. 随包或随仓库提供 LGPL-2.0 与例外条款全文 → 见 [LICENSES/LGPL-2.0-only.txt](LICENSES/LGPL-2.0-only.txt)、[LICENSES/WxWindows-exception-3.1.txt](LICENSES/WxWindows-exception-3.1.txt)；
2. 指明上游来源与获取方式 → <https://github.com/frida/frida>（tag `17.18.0`）、<https://frida.re>；
3. **若你改动过设备侧二进制**，LGPL-2.0 要求说明修改内容并可提供对应源码。

> **待你确认**：包内设备侧二进制被命名为 `huabanxie-server`（111 MB，ELF aarch64，内含 `Frida` 字样与 `huabanxie` 标记 82 处），属于对 frida-server 的**重命名/重打包构建**。如果只是改名、未改功能，建议在此记录一句「仅重命名，未修改功能」；如果打过补丁，请注明补丁内容与源码获取方式，以满足 LGPL-2.0 第 6 条。

## 三、随发布包分发的 npm 依赖

以下均位于 `runtime/node_modules/`，许可取自各自 `package.json`：

| 包 | 版本 | 许可 |
|---|---|---|
| `frida` | 17.18.0 | LGPL-2.0 WITH WxWindows-exception-3.1 |
| `xlsx`（SheetJS CE） | 0.20.3 | Apache-2.0 |
| `jszip` | 3.10.2 | MIT OR GPL-3.0-or-later（本项目按 **MIT** 使用） |
| `pako` | 1.0.11 | MIT AND Zlib |
| `minimatch` | 10.2.6 | BlueOak-1.0.0 |
| `brace-expansion` | 5.0.9 | MIT |
| `balanced-match` | 4.0.4 | MIT |
| `bindings` | 1.5.0 | MIT |
| `file-uri-to-path` | 1.0.0 | MIT |
| `immediate` | 3.0.6 | MIT |
| `inherits` | 2.0.4 | ISC |
| `lie` | 3.3.0 | MIT |
| `readable-stream` | 3.6.2 | MIT |
| `safe-buffer` | 5.2.1 | MIT |
| `setimmediate` | 1.0.5 | MIT |
| `string_decoder` | 1.3.0 | MIT |
| `util-deprecate` | 1.0.2 | MIT |

这些包均要求保留版权与许可声明。原始 `LICENSE` 文件随包保留在各自目录内，未做删改。

## 四、仅用于构建、不随包分发

| 工具 | 版本 | 许可 | 说明 |
|---|---|---|---|
| PyInstaller | 6.22.3 | `GPL-2.0-or-later WITH Bootloader-exception` | bootloader 例外允许把**专有/闭源**程序打包成 exe 分发；GPL 仅约束 bootloader 自身被修改或单独分发的情形 |
| 7-Zip | — | LGPL-2.1-or-later（含 unRAR 限制） | 仅用于压缩发布包，不随包分发 |

## 五、如何自行复核

```bash
# 1) npm 依赖许可（源码目录没有 node_modules，需在发布包内执行）
cd FridaFrameProbe/runtime/node_modules && for d in */; do
  printf "%-18s %s\n" "${d%/}" "$(python -c "import json;print(json.load(open('${d}package.json')).get('license','?'))")"
done

# 2) 设备侧二进制来源确认
#    应与 frida-server 同版本同架构，仅名称不同
python - <<'PY'
b=open('FridaFrameProbe/runtime/frida/huabanxie-server','rb').read()
print(b[:4], len(b), b.count(b'huabanxie'), b.count(b'Frida'))
PY

# 3) adb / Node 版本
FridaFrameProbe/runtime/adb/adb.exe version
FridaFrameProbe/runtime/node/node.exe --version
```

## 六、许可全文位置

| 文件 | 内容 |
|---|---|
| `LICENSE` | 本项目 MIT 许可 |
| `LICENSES/MIT.txt` | MIT 标准全文（供各 MIT 依赖引用） |
| `LICENSES/LGPL-2.0-only.txt` | GNU LGPL 2.0 全文（frida） |
| `LICENSES/WxWindows-exception-3.1.txt` | frida 所带例外条款全文 |
| `LICENSES/Apache-2.0.txt` | Apache 2.0 全文（adb、xlsx） |

PSF-2.0（Python）与 Tcl/Tk License 全文见 <https://docs.python.org/3/license.html> 与 <https://tcl.tk/software/tcltk/license.html>；对应二进制为未修改的官方发行版。
