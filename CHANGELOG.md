# Changelog

All notable changes to `pagetrap` are documented in this file.

## [v0.1.1] - 2026-12-25

Maintenance release (`0.1.1` in `pyproject.toml`; `pagetrap --version` outputs `pagetrap 0.1.1`).

### Changed
- Aligned `.github/workflows/publish-pypi.yml` (OIDC Trusted Publishing for `pagetrap`), PEP 639 packaging metadata (`pyproject.toml`), `MANIFEST.in` source-distribution rules, and macOS CI matrix trimming inside the tagged `v0.1.1` release.
- Included the cross-OS deterministic AAR `ZipInfo` fix (`create_system=3`, `external_attr`, `ZIP_DEFLATED` in `examples/build_fixtures.py` and regenerated synthetic AAR fixtures).
- Bumped package version, CLI `--version` output (`pagetrap 0.1.1`), SVG version badge, and README references from `0.1.0` to `0.1.1`.

## [v0.1.0] - 2026-12-24

First stable release (`0.1.0` in `pyproject.toml`; `pagetrap --version` outputs `pagetrap 0.1.0`).

### Changed
- Promoted `v0.1.0-preview.1` to stable `v0.1.0` after full unit-test (23/23), three-state exit contract (`0`/`1`/`2`), ELF64/source rule coverage (`PT1xx`–`PT3xx`), `<USER_HOME>`/`<REDACTED_SECRET>` redaction, and zero-script CSP HTML report verification.
- Updated release badges, SVG version badge, and packaging metadata (`pyproject.toml` `0.1.0`, `Development Status :: 4 - Beta`).

## [v0.1.0-preview.1] - 2026-12-19

### Added
- Pure Python 3.11+ standard-library CLI (`pagetrap` / `python -m pagetrap`) with zero third-party runtime dependencies, zero `objdump`/NDK/Gradle dependencies, 100% offline deterministic execution, and strict three-state exit contract (`0` pass, `1` fail, `2` unable).
- `pagetrap scan <target> [--src <jni-cpp-dir>] [--out <new-dir>] [--format text|json] [--fail-on high|medium|low] [--max-file-bytes N] [--max-entries N]` supporting `.so`, `.aar`, `.apk`, `.aab`, and source directories, plus `pagetrap --version` (`pagetrap 0.1.0-preview.1`).
- Source & build rules (`PT1xx`):
  - `PT101` (`high`): Comment-safe detection of hardcoded `PAGE_SIZE`/`PAGE_MASK`/`PAGE_SHIFT` macros/constants and direct `4096`/`0x1000`/`4095`/`0xfff` literals passed to `mmap`/`mmap64`/`munmap`/`mprotect`/`madvise`/`posix_memalign`/`aligned_alloc`/`memalign`.
  - `PT102` (`medium`/`high`): Manual page-shift/mask/division arithmetic (`>> 12`, `<< 12`, `& ~4095`, `& 0xfff`, `/ 4096`) near page/buffer/memory keywords, plus missing `sysconf(_SC_PAGESIZE)`/`getpagesize()` flags where hardcoded constants appear.
  - `PT103` (`medium`): Build configuration risks in `CMakeLists.txt`, `Application.mk`/`Android.mk`, and `build.gradle(.kts)`/`gradle.properties`/`libs.versions.toml` (missing `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` or `-Wl,-z,max-page-size=16384`, explicit `< 16384` flags, or pinned NDK `< 27`).
- Pure-stdlib ELF64 deep binary rules (`PT2xx`):
  - `PT201` (`high`, heuristic): Flags ELF64 `.so` binaries importing `mmap`/`mmap64`/`mprotect`/`munmap`/`madvise`/`posix_memalign` without importing `getpagesize` or `sysconf`—catching runtime traps even when `PT_LOAD p_align >= 16384`.
  - `PT202` (`medium`): Flags `PT_LOAD p_align < 16384` / offset-vaddr incongruence AND `PT_GNU_RELRO` segment-end misalignment overlapping writable `PT_LOAD` 16 KB pages.
  - `PT203` (`medium`, heuristic): Flags custom allocator/runtime signatures (`je_malloc`, `tc_malloc`, `mi_malloc`, `scudo_`, `rpmalloc`, `dlmalloc`) in `.dynsym`/`.symtab`/`.dynstr`/`.rodata` plus raw AArch64 (`EM_AARCH64`) and x86_64 (`EM_X86_64`) `.text` page-size immediate (`0x1000`/`0xfff`) heuristic hits with explicit non-disassembly disclaimers.
  - Honest scope reporting (`no_64bit_native_libs`, exit `0`) for valid pure-Java Android archives or standalone ELF32 `.so` files when `--src` is absent.
- Create-only remediation reports (`PT3xx`) under `--out <new-dir>`: `report.json` (SHA-256 input fingerprints, confidence labels, redacted paths), `report.md` (PR-ready findings, `sysconf(_SC_PAGESIZE)` snippets, `adb` 16 KB emulator smoke commands), and zero-script CSP-hardened `report.html`.
- Fail-closed safety guards (path traversal, symlinks/reparse points, zip-slip, duplicate/colliding ZIP members, encrypted/symlink ZIP entries, zip-bomb ratio/byte bounds, oversized inputs, existing `--out` refusal) and mandatory `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
- Deterministic synthetic fixture generator (`examples/build_fixtures.py`), compact synthetic AAR + C++/CMake fixtures, `examples/run_demo.py`, 15-second terminal GIF, overview SVG, verbatim offline transcript, equal-line bilingual READMEs, `unittest` suite, and cross-platform CI (Linux/macOS/Windows, Python 3.11–3.13).
