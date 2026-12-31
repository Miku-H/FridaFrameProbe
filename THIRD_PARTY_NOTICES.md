# 第三方组件与许可（Third-Party Notices）

本文件记录 FridaFrameProbe 源码与**发布包**中所含第三方组件的许可溯源结果。结论基于发布包内实际文件的声明（`package.json` / 二进制字符串）与上游协议原文，不依赖记忆。

> 本文件是合规记录，不构成法律意见。若要将本项目用于商业分发，请就 LGPL 相关义务自行复核或咨询律师。

## 一、本项目的许可

本项目**自身代码**（`frida_frame_probe_ui.py`、`frida_frame_probe_host.py`、`emulator_adb.py`、`frida_frame_probe.js` 等）以 **MIT** 许可发布，全文见 [LICENSE](LICENSE)。

之所以可以用 MIT：所依赖的 frida 采用 `LGPL-2.0 WITH WxWindows-exception-3.1`，该例外**明确允许以自有条款分发二进制**（见下文第二节），因此不存在「必须整体 GPL」的传染问题。

## 二、随发布包分发的组件

| 组件 | 版本 | 许可 | 在包内的位置 |
|---|---|---|---|
| **Frida**（Python 绑定 `_frida.pyd`） | 17.18.0 | `LGPL-2.0 WITH WxWindows-exception-3.1` | `_internal/frida/_frida.pyd`（`frida` pip 包，稳定 ABI cp37-abi3） |
| **Frida**（设备侧 server） | 17.x（phantom-frida 构建） | `LGPL-2.0 WITH WxWindows-exception-3.1` | `runtime/frida/huabanxie-server`（ELF aarch64，phantom-frida 构建，随主包附带） |
| **Python** | 3.14 | PSF-2.0 | `_internal/python314.dll` |
| **Tcl/Tk** | 9.0 | Tcl/Tk License（BSD 风格） | `_internal/tcl90.dll`、`_internal/tcl9tk90.dll`、`_internal/_tkinter.pyd` |
| **Android SDK Platform-Tools**（adb） | 36.0.0（`1.0.41`） | Apache-2.0 | `runtime/adb/adb.exe` 及其 DLL |

> 0.5.0 起采集宿主改用 Python frida 绑定，发布包不再包含 Node.js 与 `node_modules/`。

### frida 的许可义务（唯一需要注意的一项）

`frida` 的 `package.json` 声明为 `LGPL-2.0 WITH WxWindows-exception-3.1`。该例外第 2 条原文：

> The exception is that you may use, copy, link, modify and distribute under your own terms, binary object code versions of works based on the Library.

即：**可以按你自己的条款分发 frida 的二进制形式**，这也是本项目能用 MIT 的前提。实践中仍建议（本项目已做到）：

1. 随包或随仓库提供 LGPL-2.0 与例外条款全文 → 见 [LICENSES/LGPL-2.0-only.txt](LICENSES/LGPL-2.0-only.txt)、[LICENSES/WxWindows-exception-3.1.txt](LICENSES/WxWindows-exception-3.1.txt)；
2. 指明上游来源与获取方式 → <https://github.com/frida/frida>（tag `17.18.0`）、<https://frida.re>；
3. **若你改动过设备侧二进制**，LGPL-2.0 要求说明修改内容并可提供对应源码。

> **设备侧二进制说明**：包内设备侧二进制 `huabanxie-server`（111,587,168 字节，ELF aarch64，内含 `Frida` 字样与 `huabanxie` 标记 82 处）与 pcrtool 分发的同名文件 SHA-256 完全一致（`dfbcb2d1f856967e9816a465eb0e5a9c3aab1bb75a0b9c35d33c0db1ea626938`）。据 pcrtool 使用说明，它是「由 phantom-frida 编译而来、做过一层隐藏」的 frida-server 构建，本项目**未对其做任何修改**，仅原样分发。若需要对应源码/构建方式，请向 phantom-frida 项目（或其发布方）获取。

## 三、第三方依赖说明

0.5.0 起发布包不再包含任何 npm 依赖（Node.js 与 `node_modules/` 已整体移除）。
Python 侧 frida 绑定（pip 包 `frida 17.18.0`）仅依赖标准库与随包提供的 Python 运行时；
随包保留其 `LICENSE` 声明，协议全文为上方 LGPL-2.0 + WxWindows 例外。

0.4.3 曾从 PyInstaller 的 `_internal/` 中排除未使用的 `ssl` / `_ssl` / `hashlib` / `_hashlib`
（不再分发 OpenSSL 运行库 libssl-3.dll / libcrypto-3.dll），0.5.0 延续该设置。

## 四、仅用于构建、不随包分发

| 工具 | 版本 | 许可 | 说明 |
|---|---|---|---|
| PyInstaller | 6.22.3 | `GPL-2.0-or-later WITH Bootloader-exception` | bootloader 例外允许把**专有/闭源**程序打包成 exe 分发；GPL 仅约束 bootloader 自身被修改或单独分发的情形 |
| 7-Zip | — | LGPL-2.1-or-later（含 unRAR 限制） | 仅用于压缩发布包，不随包分发 |

## 五、如何自行复核

```bash
# 1) 包内 frida Python 绑定声明（_frida.pyd 内含 Frida 字样）
python - <<'PY'
b=open('FridaFrameProbe/_internal/frida/_frida.pyd','rb').read()
print(len(b), b.count(b'Frida'))
PY

# 2) 设备侧二进制来源确认（随主包附带）
#    应与 frida-server 同版本同架构，phantom-frida 构建
python - <<'PY'
b=open('FridaFrameProbe/runtime/frida/huabanxie-server','rb').read()
print(b[:4], len(b), b.count(b'huabanxie'), b.count(b'Frida'))
PY

# 3) adb 版本
FridaFrameProbe/runtime/adb/adb.exe version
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
