# pagetrap

[![CI](https://github.com/LeeJUNhao791/pagetrap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/pagetrap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/pagetrap)](https://github.com/LeeJUNhao791/pagetrap/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**Don't trust `readelf` alone for Android 16 KB pages: catch hardcoded `PAGE_SIZE=4096` traps, missing `sysconf`/`getpagesize` imports, and RELRO/allocator risks in `.so`, `.aar`, `.apk`, `.aab`, and JNI sources — offline in milliseconds.**

> Install `v0.1.1` via PyPI once published (`pip install pagetrap` / `uvx pagetrap`) or from source in a fresh virtual environment (`pip install .`). GitHub tag `v0.1.1` matches `pyproject.toml` `0.1.1`; `pagetrap --version` prints `pagetrap 0.1.1`.

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; Zero `objdump`/NDK/Gradle dependency &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/pagetrap-demo-transcript.txt) &middot; [Synthetic fixture builder](examples/build_fixtures.py) — *15-second terminal GIF and overview SVG are rendered from real offline CLI executions on tiny synthetic bundled fixtures, not a real device/emulator recording.*

![pagetrap 15-second offline Android 16 KB runtime trap scanner demo](docs/assets/pagetrap-demo.gif)

![pagetrap catches runtime 16 KB traps that pass readelf vs clean AAR pass overview](docs/assets/pagetrap-demo.svg)

---

## Why `pagetrap`?

Passing `readelf -l` (`PT_LOAD p_align >= 16384`) is necessary—but **not sufficient**—for Android 16 KB page-size compatibility. Native libraries and JNI wrappers frequently pass ELF alignment gates yet still crash with `EINVAL`, `SIGSEGV`, or `SIGBUS` on 16 KB devices because they hardcode `4096` / `0x1000` in `#define PAGE_SIZE`, pass `4096` directly to `mmap`/`mprotect`, shift pages with `>> 12` or `& ~4095`, import `mmap`-family APIs without ever importing `sysconf` or `getpagesize`, leave `PT_GNU_RELRO` ending mid-16 KB page over writable `.data`/`.bss`, or bundle older custom allocators.

`pagetrap` runs a deterministic, read-only offline scan across `.so`, `.aar`, `.apk`, `.aab`, and C/C++/Rust/CMake source trees using only the Python standard library:

1. **`PT1xx` source & build rules** — Safely strips C/C++/Rust comments and string literals before catching hardcoded `PAGE_SIZE=4096` constants, direct `mmap`-family literals, manual `>> 12` / `& ~4095` arithmetic, missing `sysconf(_SC_PAGESIZE)` lookups, and missing CMake/ndk-build/Gradle 16 KB flags or pinned NDK `< 27`.
2. **`PT2xx` pure-stdlib ELF64 deep rules** — Parses ELF64 program/section headers, `.dynsym`/`.dynstr`, `.symtab`, `.rodata`, and `.text` directly with `struct` to catch `PT201` import gaps **even when `PT_LOAD p_align >= 16384`**, `PT202` `PT_LOAD` and `PT_GNU_RELRO` boundary overlaps, and `PT203` allocator signatures plus raw AArch64/x86_64 `.text` immediate heuristics.
3. **`PT3xx` create-only remediation reports** — Optionally writes `report.json` (SHA-256 input fingerprints, confidence labels, redacted paths), PR-ready `report.md` (`sysconf(_SC_PAGESIZE)` snippets + `adb` 16 KB smoke commands), and zero-script CSP-hardened `report.html` into a brand-new `--out` directory.

---

## 15-Second Quickstart

### Install from PyPI (once published)

```bash
# Install into a virtual environment, or run ephemerally with uvx
pip install pagetrap
uvx pagetrap --version
```

### Run without installing

```bash
PYTHONPATH=src python -B -m pagetrap --version
python -B examples/run_demo.py
```

### Source / editable install

```bash
python -m pip install --no-deps -e .
pagetrap --version
```

### Core CLI Workflow

```bash
# 1. Catch runtime & source traps on a synthetic AAR that PASSES readelf PT_LOAD >= 16384 (exits 1) + create-only reports
pagetrap scan examples/vendor-16kb-trap.aar --src examples/jni --out ./pagetrap-report

# 2. Verify a clean 16 KB AAR + JNI source using sysconf(_SC_PAGESIZE) passes (exits 0)
pagetrap scan examples/vendor-clean.aar --src examples/jni-clean

# 3. Scan an APK, AAB, standalone .so, or JNI source directory with JSON stdout
pagetrap scan path/to/app-release.aab --format json --fail-on medium
```

---

## Deterministic Rule Table (`PT101`–`PT3xx`)

| Rule ID | Family | Severity | Confidence | What It Catches |
| :---: | :---: | :---: | :---: | :--- |
| `PT101` | `PT1xx` | high | high | Hardcoded `PAGE_SIZE`/`PAGE_MASK`/`PAGE_SHIFT` macros/constants in C/C++/header/Rust and direct `4096`/`0x1000`/`4095`/`0xfff` literals passed to `mmap`/`mmap64`/`munmap`/`mprotect`/`madvise`/`posix_memalign`/`aligned_alloc`/`memalign` (comment & string safe). |
| `PT102` | `PT1xx` | medium / high | medium / high | Manual page-shift/mask/division arithmetic (`>> 12`, `<< 12`, `& ~4095`, `& 0xfff`, `/ 4096`) near page/buffer/memory keywords (escalates to `high` if no `sysconf`/`getpagesize` exists), plus missing runtime page-size query flags where `PT101` hits occur. |
| `PT103` | `PT1xx` | medium | medium / high | Build config risks in `CMakeLists.txt`, `Application.mk`, `build.gradle(.kts)`, `gradle.properties`, and `libs.versions.toml`: missing `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` or `-Wl,-z,max-page-size=16384`, explicit opt-outs/`< 16384` flags, or pinned NDK `< 27`. |
| `PT201` | `PT2xx` | high | heuristic_high | Pure-stdlib ELF64 `.dynsym`/`.dynstr` audit: `.so` imports `mmap`/`mmap64`/`mprotect`/`munmap`/`madvise`/`posix_memalign`/`aligned_alloc` yet does NOT import `getpagesize` or `sysconf` — **even when `PT_LOAD p_align >= 16384`**. Notes `getauxval` if present. |
| `PT202` | `PT2xx` | medium | high / medium | `PT_LOAD p_align < 16384`, non-power-of-two alignment, or `p_vaddr % 16384 != p_offset % 16384` congruence failure; AND `PT_GNU_RELRO` segment end misalignment overlapping a writable `PT_LOAD` segment within the same 16 KB page boundary. |
| `PT203` | `PT2xx` | medium | heuristic | Known custom allocator/runtime indicators (`je_malloc`, `tc_malloc`, `mi_malloc`, `rpmalloc`, `dlmalloc`, `scudo_`) in symbols/`.rodata`, plus raw AArch64 (`EM_AARCH64`) & x86_64 (`EM_X86_64`) `.text` immediate pattern scan for `0x1000`/`0xfff` (**NOT full disassembly**). |
| `PT3xx` | `PT3xx` | report | n/a | Create-only `--out <new-dir>` bundle: `report.json` (SHA-256 input fingerprints + confidence + redacted paths), `report.md` (PR-ready findings + `sysconf` snippet + `adb` 16 KB smoke commands), and zero-script CSP-hardened `report.html`. |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `pagetrap scan <target>` | Read-only static scan of `.so`, `.aar`, `.apk`, `.aab`, or source directory | `--src <jni-cpp-dir>`, `--out <new-dir>`, `--format text\|json`, `--fail-on high\|medium\|low`, `--max-file-bytes N`, `--max-entries N` |
| `pagetrap --version` | Print installed version (`pagetrap 0.1.1`) and exit `0` | — |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | No blocking traps at or above `--fail-on` (default `medium`), valid pure-Java archive or ELF32 `.so` (`scope_status: "no_64bit_native_libs"`), or `--version` succeeded. |
| `1` | `fail` | Valid target scanned; at least one `PT101`–`PT203` trap met or exceeded `--fail-on`. |
| `2` | `unable` | Invalid args, missing/corrupt/unsupported/oversized/non-applicable target, `--max-entries` exceeded, path traversal/symlink/reparse-point rejected, zip-slip/duplicate/symlink/encrypted/zip-bomb rejected, or existing `--out` refused. |

---

## Android 16 KB Tooling Matrix

`pagetrap` complements sibling zero-dependency offline Android delivery tools:

| Tool | Primary Question | Complementary Focus |
| --- | --- | --- |
| [`android-sdk-toolkit`](https://github.com/LeeJUNhao791/android-sdk-toolkit) (`ghost-16k`) | Which transitive Maven AAR caused my `PT_LOAD p_align < 16384` failure? | `PT_LOAD` / APK ZIP alignment audit, local Gradle cache SHA-256 AAR attribution, transitive dependency chains, and local 16 KB upgrade radar. |
| [`aar2uts`](https://github.com/LeeJUNhao791/aar2uts) | How do I wrap or upgrade an Android `.aar`/`.jar` into a uni-app UTS plugin? | `.aar`/`.jar` API inspection, UTS scaffold generation, 4-D SDK upgrade audit, and HarmonyOS NEXT NAPI parity audit. |
| **`pagetrap`** (this repo) | Will a `.so` that **already passes `readelf`** still crash on 16 KB devices? | Deep `PT1xx` source/build traps (`4096`, `>> 12`, CMake/NDK) + `PT2xx` ELF64 runtime traps (`mmap` without `sysconf`/`getpagesize`, RELRO overlap, allocator/immediate heuristics). |

---

## Honest Offline Provenance & Boundaries

`pagetrap` is intentionally fast, offline, and deterministic. Understand its exact boundaries:

- **Synthetic bundled demo**: `examples/vendor-16kb-trap.aar`, `examples/vendor-clean.aar`, `examples/jni/`, `examples/jni-clean/`, the transcript, overview SVG, and 15-second GIF are built deterministically by `examples/build_fixtures.py` and rendered from real local CLI runs via `examples/run_demo.py` — never proprietary APKs, private host paths, or network calls.
- **Heuristic static signals, NOT full disassembly or emulator execution**: `PT201` flags missing `sysconf`/`getpagesize` imports even if a binary queries `AT_PAGESZ` via `getauxval` or inline syscall, and `PT203` scans raw instruction/byte patterns for `0x1000`/`0xfff` (which also appear in unrelated buffers or stack frames). Always validate critical native SDKs on a real 16 KB Android emulator or device.
- **Pure-Java AARs & 32-bit `.so` scope**: Valid Android archives with `elf64_count == 0` (and no `--src`) or standalone ELF32 `.so` files honestly report `scope_status: "no_64bit_native_libs"` and exit `0` because Android's 16 KB mandate targets 64-bit native ABIs. Empty directories or non-Android ZIPs fail closed with `exit 2`.
- **Fail-closed safety guards & redaction**: Rejects `..` path traversal, symlinks/Windows reparse points, zip-slip, duplicate/colliding ZIP members, encrypted/symlink ZIP entries, zip-bomb decompression amplification, oversized inputs, and existing `--out` paths (`exit 2`). Redacts host user paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) to `<USER_HOME>` and secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`) to `<REDACTED_SECRET>` across stdout, stderr, JSON, Markdown, and zero-script CSP-hardened HTML (`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'none'`).

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
