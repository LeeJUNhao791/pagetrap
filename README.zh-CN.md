# pagetrap

[![CI](https://github.com/LeeJUNhao791/pagetrap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/pagetrap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/pagetrap)](https://github.com/LeeJUNhao791/pagetrap/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**别只信 `readelf` 的 16 KB 对齐检查：毫秒级离线捕获 `.so`、`.aar`、`.apk`、`.aab` 与 JNI 源码中硬编码 `PAGE_SIZE=4096`、缺失 `sysconf`/`getpagesize` 导入以及 RELRO/分配器运行时陷阱。**

> 发布至 PyPI 后可直接安装 `v0.1.1`（`pip install pagetrap` / `uvx pagetrap`），也可在全新虚拟环境中从源码安装（`pip install .`）。GitHub 标签 `v0.1.1` 与 `pyproject.toml` 中的 `0.1.1` 一致；`pagetrap --version` 输出 `pagetrap 0.1.1`。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 零 `objdump`/NDK/Gradle 依赖 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/pagetrap-demo-transcript.txt) &middot; [合成样例生成脚本](examples/build_fixtures.py) — *15 秒终端 GIF 与概览 SVG 均由本地极小合成样例的真实离线 CLI 运行结果渲染，并非真机或模拟器录屏。*

![pagetrap 15 秒离线 Android 16 KB 运行时陷阱扫描演示](docs/assets/pagetrap-demo.gif)

![pagetrap 捕获通过 readelf 的 16 KB 运行时陷阱 vs 干净 AAR 通过对比](docs/assets/pagetrap-demo.svg)

---

## 为什么需要 `pagetrap`？

通过 `readelf -l`（`PT_LOAD p_align >= 16384`）只是 Android 16 KB 页大小兼容的必要条件，**远远不是充分条件**。大量原生库与 JNI 封装虽然通过了 ELF 对齐门禁，但在 16 KB 真机上依然会触发 `EINVAL`、`SIGSEGV` 或 `SIGBUS`：代码在 `#define PAGE_SIZE` 里硬编码 `4096` / `0x1000`，向 `mmap`/`mprotect` 直接传入 `4096`，使用 `>> 12` 或 `& ~4095` 手算页掩码，导入了 `mmap` 系列符号却从未导入 `sysconf` 或 `getpagesize`，`PT_GNU_RELRO` 段尾落在 16 KB 页中间与可写 `.data`/`.bss` 共享同一物理页，或者内置了旧版自定义内存分配器。

`pagetrap` 仅使用 Python 标准库对 `.so`、`.aar`、`.apk`、`.aab` 及 C/C++/Rust/CMake 源码树执行只读、确定性的离线静态扫描：

1. **`PT1xx` 源码与构建规则** — 先安全剥离 C/C++/Rust 注释与字符串字面量，再检出硬编码 `PAGE_SIZE=4096` 常量、直接传给内存 API 的字面量、手写 `>> 12` / `& ~4095` 位运算、缺失 `sysconf(_SC_PAGESIZE)` 调用，以及缺失 CMake/ndk-build/Gradle 16 KB 参数或固定 NDK `< 27`。
2. **`PT2xx` 纯标准库 ELF64 深度规则** — 直接用 `struct` 解析 ELF64 程序头/节头、`.dynsym`/`.dynstr`、`.symtab`、`.rodata` 与 `.text`，**即使 `PT_LOAD p_align >= 16384`** 也能捕获 `PT201` 导入缺失、`PT202` `PT_LOAD` 与 `PT_GNU_RELRO` 边界重叠，以及 `PT203` 分配器特征与 AArch64/x86_64 `.text` 立即数启发式命中。
3. **`PT3xx` 只创建修复报告** — 支持通过新建 `--out` 目录输出 `report.json`（含输入 SHA-256 指纹、置信度标签与脱敏路径）、PR 就绪的 `report.md`（附 `sysconf(_SC_PAGESIZE)` 替换代码与 `adb` 16 KB 冒烟命令）及零脚本 CSP 加固版 `report.html`。

---

## 15 秒快速上手

### 从 PyPI 安装（发布后可用）

```bash
# 安装到虚拟环境，或通过 uvx 临时运行
pip install pagetrap
uvx pagetrap --version
```

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m pagetrap --version
python -B examples/run_demo.py
```

### 源码 / 可编辑安装

```bash
python -m pip install --no-deps -e .
pagetrap --version
```

### 核心工作流示例

```bash
# 1. 在通过了 readelf PT_LOAD >= 16384 的合成陷阱 AAR 上捕获运行时与源码陷阱（退出码 1）并输出只创建报告包
pagetrap scan examples/vendor-16kb-trap.aar --src examples/jni --out ./pagetrap-report

# 2. 验证使用 sysconf(_SC_PAGESIZE) 的干净 16 KB AAR + JNI 源码通过门禁（退出码 0）
pagetrap scan examples/vendor-clean.aar --src examples/jni-clean

# 3. 扫描 APK、AAB、独立 .so 或 JNI 源码目录并以 JSON 输出到 stdout
pagetrap scan path/to/app-release.aab --format json --fail-on medium
```

---

## 确定性检测规则表（`PT101`–`PT3xx`）

| 规则编号 | 规则族 | 严重级别 | 置信度 | 检测内容 |
| :---: | :---: | :---: | :---: | :--- |
| `PT101` | `PT1xx` | high | high | 检测 C/C++/头文件/Rust 中硬编码的 `PAGE_SIZE`/`PAGE_MASK`/`PAGE_SHIFT` 宏或常量，以及直接传给 `mmap`/`mmap64`/`munmap`/`mprotect`/`madvise`/`posix_memalign`/`aligned_alloc`/`memalign` 的 `4096`/`0x1000`/`4095`/`0xfff` 字面量（安全忽略注释与字符串）。 |
| `PT102` | `PT1xx` | medium / high | medium / high | 检测靠近页/缓冲/内存关键词的手写位移/掩码/除法运算（`>> 12`、`<< 12`、`& ~4095`、`& 0xfff`、`/ 4096`；若同文件无 `sysconf`/`getpagesize` 则升至 `high`），并对命中 `PT101` 却缺失运行时页大小查询的文件告警。 |
| `PT103` | `PT1xx` | medium | medium / high | 检测 `CMakeLists.txt`、`Application.mk`、`build.gradle(.kts)`、`gradle.properties`、`libs.versions.toml` 构建风险：缺少 `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` 或 `-Wl,-z,max-page-size=16384`、显式禁用/低于 `16384` 或固定 NDK `< 27`。 |
| `PT201` | `PT2xx` | high | heuristic_high | 纯标准库 ELF64 `.dynsym`/`.dynstr` 审计：`.so` 导入 `mmap`/`mmap64`/`mprotect`/`munmap`/`madvise`/`posix_memalign`/`aligned_alloc` 却未导入 `getpagesize` 或 `sysconf`——**即使 `PT_LOAD p_align >= 16384` 仍触发**。若存在 `getauxval` 会附加提示。 |
| `PT202` | `PT2xx` | medium | high / medium | 检测 `PT_LOAD p_align < 16384`、非 2 的幂对齐或 `p_vaddr % 16384 != p_offset % 16384` 同余错误；同时检测 `PT_GNU_RELRO` 段尾未按 16 KB 对齐且与可写 `PT_LOAD` 段重叠于同一 16 KB 物理页的风险。 |
| `PT203` | `PT2xx` | medium | heuristic | 检测符号表/`.rodata` 中的自定义分配器/运行时特征（`je_malloc`、`tc_malloc`、`mi_malloc`、`rpmalloc`、`dlmalloc`、`scudo_`），以及 AArch64（`EM_AARCH64`）与 x86_64（`EM_X86_64`）`.text` 中 `0x1000`/`0xfff` 原始立即数启发式命中（**非完整反汇编**）。 |
| `PT3xx` | `PT3xx` | report | n/a | 只创建 `--out <new-dir>` 报告包：`report.json`（含 SHA-256 输入指纹、置信度与脱敏路径）、PR 就绪 `report.md`（含 `sysconf` 替换片段与 `adb` 16 KB 冒烟命令）及零脚本 CSP 加固版 `report.html`。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | --- |
| `pagetrap scan <target>` | 只读静态扫描 `.so`、`.aar`、`.apk`、`.aab` 或源码目录 | `--src <jni-cpp-dir>`, `--out <new-dir>`, `--format text\|json`, `--fail-on high\|medium\|low`, `--max-file-bytes N`, `--max-entries N` |
| `pagetrap --version` | 输出已安装版本号（`pagetrap 0.1.1`）并退出 `0` | — |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 未触发达到 `--fail-on` 阈值（默认 `medium`）的阻塞陷阱，或为有效的纯 Java 归档 / ELF32 `.so`（`scope_status: "no_64bit_native_libs"`），或 `--version` 成功。 |
| `1` | `fail` | 有效目标已完成扫描，且至少一条 `PT101`–`PT203` 陷阱达到或超过 `--fail-on` 阈值。 |
| `2` | `unable` | 参数无效、目标缺失/损坏/不支持/超限/不适用、超出 `--max-entries`、路径穿越/软链接/重解析点被拒、zip-slip/重名/软链接/加密/zip 炸弹被拒，或已存在的 `--out` 被拒。 |

---

## Android 16 KB 工具生态定位矩阵

`pagetrap` 与同系列零依赖离线 Android 交付工具互补协作：

| 工具 | 核心回答的问题 | 互补职责 |
| --- | --- | --- |
| [`android-sdk-toolkit`](https://github.com/LeeJUNhao791/android-sdk-toolkit)（`ghost-16k`） | 到底是哪个传递依赖 Maven AAR 导致了 `PT_LOAD p_align < 16384`？ | `PT_LOAD` / APK ZIP 对齐检查、本地 Gradle 缓存 SHA-256 AAR 归因、传递依赖链还原与本地 16 KB 升级雷达。 |
| [`aar2uts`](https://github.com/LeeJUNhao791/aar2uts) | 如何将 Android `.aar`/`.jar` 封装或升级为 uni-app UTS 插件？ | `.aar`/`.jar` API 检查、UTS 插件脚手架生成、四维 SDK 升级审计与鸿蒙 NEXT NAPI 对齐审计。 |
| **`pagetrap`**（本仓库） | **已经通过 `readelf`** 的 `.so` 在 16 KB 设备上还会不会崩溃？ | 深度 `PT1xx` 源码/构建陷阱（`4096`、`>> 12`、CMake/NDK）+ `PT2xx` ELF64 运行时陷阱（缺失 `sysconf`/`getpagesize`、RELRO 重叠、分配器/立即数启发式）。 |

---

## 诚实离线来源说明与边界

`pagetrap` 刻意保持轻量、离线与确定性，请了解其明确边界：

- **纯合成离线演示样例**：`examples/vendor-16kb-trap.aar`、`examples/vendor-clean.aar`、`examples/jni/`、`examples/jni-clean/`、演示文本、概览 SVG 与 15 秒 GIF 均通过 `examples/build_fixtures.py` 与 `examples/run_demo.py` 在本地真实 CLI 运行生成，不包含任何私有 APK、宿主机路径或外部网络请求。
- **启发式静态信号而非完整反汇编或真机验证**：即使二进制通过 `getauxval(AT_PAGESZ)` 或内联系统调用获取页大小，`PT201` 仍会标记缺失 `sysconf`/`getpagesize` 导入；`PT203` 仅扫描 `0x1000`/`0xfff` 原始指令/字节模式（也可能出现在无关缓冲区或栈帧中）。关键原生 SDK 务必在 16 KB Android 模拟器或真机上完成实测。
- **纯 Java AAR 与 32 位 `.so` 适用边界**：有效的纯 Java/Kotlin Android 归档（`elf64_count == 0` 且未提供 `--src`）或独立 ELF32 `.so` 会诚实报告 `scope_status: "no_64bit_native_libs"` 并退出 `0`（Android 16 KB 强制要求针对 64 位 ABI）。空目录或非 Android ZIP 会以退出码 `2` 失败关闭。
- **失败关闭安全护栏与强制脱敏**：拒绝 `..` 路径穿越、软链接/Windows 重解析点、zip-slip、重名/碰撞 ZIP 成员、加密/软链接 ZIP 条目、zip 炸弹解压膨胀、超限文件与已存在的 `--out` 路径（`exit 2`）。跨 stdout、stderr、JSON、Markdown 与零脚本 CSP 加固版 HTML（`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'none'`）自动将宿主机用户路径（`C:\Users\*`、`D:/Users/*`、`/Users/*`、`/home/*`）脱敏为 `<USER_HOME>`，并将密钥前缀（`sk-`、`ghp_`、`github_pat_`、`AKIA`、`AIza`、`xoxb-`）擦除为 `<REDACTED_SECRET>`。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
