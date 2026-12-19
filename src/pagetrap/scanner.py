"""Scan orchestrator for .so, .aar, .apk, .aab, and source directories (+ optional --src)."""

from __future__ import annotations

import io
import os
from pathlib import Path
import time
from typing import Any
import zipfile

from pagetrap import __version__
from pagetrap.elf64 import audit_elf_bytes
from pagetrap.errors import UnableError
from pagetrap.models import ElfAuditResult, Finding
from pagetrap.safety import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_FILE_BYTES,
    MAX_TOTAL_EXTRACTED_FLOOR_BYTES,
    check_not_symlink,
    format_display_path,
    read_bytes_bounded,
    read_zip_member_bounded,
    reject_path_traversal,
    sha256_bytes,
    validate_zip_archive_entries,
    walk_directory_safe,
)
from pagetrap.source_scanner import is_build_file, is_source_file, scan_build_files, scan_source_text

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".aar", ".apk", ".aab"})

SYSCONF_SNIPPET = """\
#include <unistd.h>

static size_t runtime_page_size() {
    static const size_t kPageSize = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    return kPageSize > 0 ? kPageSize : 16384;
}

static size_t align_up(size_t n) {
    const size_t ps = runtime_page_size();
    return (n + ps - 1) & ~(ps - 1);
}"""

CMAKE_SNIPPET = """\
# Prefer NDK r28+ (16 KB alignment by default), or on NDK r27:
target_link_options(<your_target> PRIVATE "LINKER:-z,max-page-size=16384")
# In build.gradle.kts:
# defaultConfig { externalNativeBuild { cmake { arguments += "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON" } } }"""

ADB_SMOKE_COMMANDS: list[str] = [
    "adb shell getconf PAGE_SIZE   # Expect 16384 on a 16 KB emulator/device",
    "adb install -r path/to/app-debug.apk",
    "adb shell am start -n <pkg>/<activity>",
    'adb logcat -d | grep -E "dlopen|16k|SIGSEGV|SIGBUS|mprotect|mmap"',
]


def _scan_archive_bytes(
    data: bytes,
    archive_display: str,
    *,
    max_file_bytes: int,
    max_entries: int,
) -> tuple[list[ElfAuditResult], list[Finding], int, bool]:
    """Validate and inspect every .so inside an .aar/.apk/.aab ZIP archive."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as exc:
        raise UnableError("E_CORRUPT_ARCHIVE", f"Invalid or corrupt Android archive {archive_display}: {exc}") from exc

    audits: list[ElfAuditResult] = []
    findings: list[Finding] = []
    so_seen = 0
    is_android_archive = False
    cumulative_bytes = 0
    max_total_bytes = max(MAX_TOTAL_EXTRACTED_FLOOR_BYTES, max_file_bytes * 2)

    with zf:
        entries = validate_zip_archive_entries(zf, max_entries=max_entries, archive_label=archive_display)
        for info, norm_name in entries:
            if info.is_dir():
                continue
            low = norm_name.lower()
            if low in ("androidmanifest.xml", "classes.jar", "classes.dex", "base/manifest/androidmanifest.xml"):
                is_android_archive = True
            if low.endswith(".so"):
                so_seen += 1
                so_bytes = read_zip_member_bounded(
                    zf,
                    info,
                    norm_name=norm_name,
                    max_member_bytes=max_file_bytes,
                    archive_size_bytes=len(data),
                    cumulative_bytes_so_far=cumulative_bytes,
                    max_total_bytes=max_total_bytes,
                )
                cumulative_bytes += len(so_bytes)
                entry_display = f"{archive_display}!/{norm_name}"
                audit, elf_findings = audit_elf_bytes(so_bytes, entry_display)
                audits.append(audit)
                findings.extend(elf_findings)

    return audits, findings, so_seen, is_android_archive


def _scan_source_dir(
    raw_dir: str | Path,
    *,
    max_file_bytes: int,
    max_entries: int,
    scan_so_files: bool,
    label: str,
) -> tuple[list[dict[str, Any]], list[ElfAuditResult], list[Finding], dict[str, int]]:
    """Safely scan a directory of C/C++/Rust/build files (and optionally .so files)."""
    root, files = walk_directory_safe(raw_dir, max_entries=max_entries, label=label)
    fingerprints: list[dict[str, Any]] = []
    elf_audits: list[ElfAuditResult] = []
    findings: list[Finding] = []
    build_inputs: list[tuple[Path, str]] = []
    counts = {
        "files_scanned": 0,
        "source_files_scanned": 0,
        "build_files_scanned": 0,
        "so_files_seen": 0,
    }

    for fpath in files:
        if is_source_file(fpath):
            _, raw = read_bytes_bounded(fpath, max_bytes=max_file_bytes, root=root, label="source file")
            text = raw.decode("utf-8", errors="replace")
            rel_display = _relative_display(root, fpath)
            fingerprints.append({"path": rel_display, "size_bytes": len(raw), "sha256": sha256_bytes(raw)})
            findings.extend(scan_source_text(text, rel_display, is_rust=fpath.suffix.lower() == ".rs"))
            counts["files_scanned"] += 1
            counts["source_files_scanned"] += 1
        elif is_build_file(fpath):
            _, raw = read_bytes_bounded(fpath, max_bytes=max_file_bytes, root=root, label="build file")
            text = raw.decode("utf-8", errors="replace")
            rel_display = _relative_display(root, fpath)
            fingerprints.append({"path": rel_display, "size_bytes": len(raw), "sha256": sha256_bytes(raw)})
            build_inputs.append((Path(rel_display), text))
            counts["files_scanned"] += 1
            counts["build_files_scanned"] += 1
        elif scan_so_files and fpath.suffix.lower() == ".so":
            _, raw = read_bytes_bounded(fpath, max_bytes=max_file_bytes, root=root, label="ELF binary")
            rel_display = _relative_display(root, fpath)
            fingerprints.append({"path": rel_display, "size_bytes": len(raw), "sha256": sha256_bytes(raw)})
            audit, elf_findings = audit_elf_bytes(raw, rel_display)
            elf_audits.append(audit)
            findings.extend(elf_findings)
            counts["files_scanned"] += 1
            counts["so_files_seen"] += 1

    if build_inputs:
        findings.extend(scan_build_files(build_inputs))

    return fingerprints, elf_audits, findings, counts


def _relative_display(root: Path, fpath: Path) -> str:
    try:
        rel = fpath.relative_to(root)
        return format_display_path(Path(root.name) / rel) if root.name else format_display_path(rel)
    except ValueError:
        return format_display_path(fpath)


def scan_target(
    target_path: str | Path,
    *,
    src_dir: str | Path | None = None,
    fail_on: str = "medium",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> dict[str, Any]:
    """Run deterministic offline 16 KB trap scan on a .so, .aar, .apk, .aab, or directory (+ optional --src)."""
    if fail_on not in ("high", "medium", "low"):
        raise UnableError("E_INVALID_ARGS", f"Invalid --fail-on value: {fail_on}")
    if max_file_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_file_bytes}.")
    if max_entries <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-entries must be positive, got {max_entries}.")

    t0 = time.perf_counter()
    target = reject_path_traversal(target_path, label="target")
    check_not_symlink(target, label="target")
    if not os.path.lexists(target):
        raise UnableError("E_FILE_NOT_FOUND", f"Missing target: {format_display_path(target)}")

    target_display = format_display_path(target)
    src_display: str | None = format_display_path(src_dir) if src_dir is not None else None

    fingerprints: list[dict[str, Any]] = []
    elf_audits: list[ElfAuditResult] = []
    raw_findings: list[Finding] = []
    files_scanned = 0
    source_files_scanned = 0
    build_files_scanned = 0
    so_files_seen = 0
    is_android_archive = False

    if target.is_dir():
        target_type = "dir"
        fps, audits, fnds, cnts = _scan_source_dir(
            target,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
            scan_so_files=True,
            label="target directory",
        )
        fingerprints.extend(fps)
        elf_audits.extend(audits)
        raw_findings.extend(fnds)
        files_scanned += cnts["files_scanned"]
        source_files_scanned += cnts["source_files_scanned"]
        build_files_scanned += cnts["build_files_scanned"]
        so_files_seen += cnts["so_files_seen"]
    else:
        ext = target.suffix.lower()
        if ext == ".so":
            target_type = "so"
            _, data = read_bytes_bounded(target, max_bytes=max_file_bytes, label="ELF binary")
            fingerprints.append({"path": target_display, "size_bytes": len(data), "sha256": sha256_bytes(data)})
            audit, elf_findings = audit_elf_bytes(data, target_display)
            elf_audits.append(audit)
            raw_findings.extend(elf_findings)
            files_scanned += 1
            so_files_seen += 1
        elif ext in ARCHIVE_EXTENSIONS:
            target_type = ext.lstrip(".")
            _, data = read_bytes_bounded(target, max_bytes=max_file_bytes, label="Android archive")
            fingerprints.append({"path": target_display, "size_bytes": len(data), "sha256": sha256_bytes(data)})
            audits, arc_findings, arc_so_seen, is_android_archive = _scan_archive_bytes(
                data, target_display, max_file_bytes=max_file_bytes, max_entries=max_entries
            )
            elf_audits.extend(audits)
            raw_findings.extend(arc_findings)
            files_scanned += 1
            so_files_seen += arc_so_seen
        else:
            raise UnableError(
                "E_UNSUPPORTED_TARGET",
                f"Unsupported target type `{ext or '<none>'}` (expected .so, .aar, .apk, .aab, or directory): {target_display}",
            )

    if src_dir is not None:
        s_fps, _s_audits, s_fnds, s_cnts = _scan_source_dir(
            src_dir,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
            scan_so_files=False,
            label="--src directory",
        )
        fingerprints.extend(s_fps)
        raw_findings.extend(s_fnds)
        files_scanned += s_cnts["files_scanned"]
        source_files_scanned += s_cnts["source_files_scanned"]
        build_files_scanned += s_cnts["build_files_scanned"]

    elf64_audits = [a for a in elf_audits if a.is_elf64]
    elf32_count = sum(1 for a in elf_audits if not a.is_elf64)
    elf64_count = len(elf64_audits)
    pt_load_aligned_elf64 = sum(1 for a in elf64_audits if a.pt_load_aligned_16k)
    pt_load_misaligned_elf64 = elf64_count - pt_load_aligned_elf64

    # Non-applicable empty directory (no source, no build files, no .so files)
    if target_type == "dir" and files_scanned == 0:
        raise UnableError(
            "E_NON_APPLICABLE",
            f"No C/C++/Rust sources, build files, or .so binaries found in directory: {target_display}",
        )

    # Non-applicable archive that isn't even recognizable as Android and holds no .so files
    if target_type in ("aar", "apk", "aab") and so_files_seen == 0 and not is_android_archive and src_dir is None:
        raise UnableError(
            "E_NON_APPLICABLE",
            f"Archive contains no .so libraries and no Android manifest/classes marker: {target_display}",
        )

    scope_status = "scanned"
    scope_note = "Scanned ELF64 binaries and/or native source & build configurations."
    if elf64_count == 0 and source_files_scanned == 0 and build_files_scanned == 0:
        scope_status = "no_64bit_native_libs"
        if elf32_count > 0:
            scope_note = (
                f"Only 32-bit ELF ({elf32_count}) library found; Android 16 KB page-size mandate applies to 64-bit ABIs."
            )
        else:
            scope_note = (
                "Pure-Java/Kotlin Android archive (elf64_count=0 and no --src provided). "
                "No 64-bit native libraries to trap-scan."
            )

    # Finalize blocking flags deterministically (numeric line ordering within the same file)
    processed = [f.with_blocking(fail_on) for f in raw_findings]
    processed.sort(key=lambda f: (f.rule_id, f.location.rsplit(":", 1)[0], f.line or 0, f.location, f.rule_name))

    counts_by_rule: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    blocking_count = 0
    for f in processed:
        counts_by_rule[f.rule_id] = counts_by_rule.get(f.rule_id, 0) + 1
        counts_by_severity[f.severity] = counts_by_severity.get(f.severity, 0) + 1
        if f.blocking:
            blocking_count += 1

    exit_code = 1 if blocking_count > 0 else 0
    status = "fail" if exit_code == 1 else "pass"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "schema_version": "1.0",
        "pagetrap_version": __version__,
        "command": "scan",
        "target": target_display,
        "target_type": target_type,
        "src_dir": src_display,
        "scope_status": scope_status,
        "scope_note": scope_note,
        "status": status,
        "exit_code": exit_code,
        "fail_on": fail_on,
        "elapsed_ms": elapsed_ms,
        "input_fingerprints": fingerprints,
        "stats": {
            "files_scanned": files_scanned,
            "source_files_scanned": source_files_scanned,
            "build_files_scanned": build_files_scanned,
            "so_files_seen": so_files_seen,
            "elf64_count": elf64_count,
            "elf32_count": elf32_count,
            "pt_load_aligned_elf64_count": pt_load_aligned_elf64,
            "pt_load_misaligned_elf64_count": pt_load_misaligned_elf64,
        },
        "elf_audits": [a.to_dict() for a in elf_audits],
        "summary": {
            "finding_count": len(processed),
            "blocking_count": blocking_count,
            "counts_by_rule": counts_by_rule,
            "counts_by_severity": counts_by_severity,
        },
        "findings": [f.to_dict() for f in processed],
        "remediation_plan": {
            "sysconf_snippet": SYSCONF_SNIPPET,
            "cmake_snippet": CMAKE_SNIPPET,
            "adb_smoke_commands": ADB_SMOKE_COMMANDS,
        },
    }
