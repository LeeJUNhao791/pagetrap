"""Comment-safe source & build configuration scanner for PT101/PT102/PT103."""

from __future__ import annotations

from pathlib import Path
import re

from pagetrap.models import Finding
from pagetrap.safety import format_display_path, redact_text

SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".rs", ".inl", ".inc"}
)

BUILD_FILENAMES: frozenset[str] = frozenset(
    {
        "cmakelists.txt",
        "application.mk",
        "android.mk",
        "build.gradle",
        "build.gradle.kts",
        "gradle.properties",
        "libs.versions.toml",
    }
)

_MEM_API_NAMES = r"(?:mmap64|mmap|munmap|mprotect|madvise|posix_memalign|aligned_alloc|memalign)"
_PAGE_CONST_VAL = r"(?:4096|0[xX]1000|4095|0[xX]0*[fF]{3})(?:[uUlL]{0,3}|usize|i32|u32|i64|u64)?\b"

_MACRO_PAGE_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(?P<name>[A-Za-z0-9_]*PAGE_SIZE[A-Za-z0-9_]*|PAGESIZE|PAGE_MASK)\b"
    r"[ \t]+\(?[ \t]*~?[ \t]*(?:4096|0[xX]1000|4095|0[xX]0*[fF]{3}|1[ \t]*<<[ \t]*12)"
    r"(?:[uUlL]{0,3})?\b",
    re.MULTILINE,
)

_MACRO_SHIFT_RE = re.compile(
    r"^[ \t]*#[ \t]*define[ \t]+(?P<name>[A-Za-z0-9_]*PAGE_SHIFT)\b[ \t]+\(?[ \t]*12[uUlL]{0,3}\b",
    re.MULTILINE,
)

_RUST_CONST_RE = re.compile(
    r"\b(?:const|static)\s+(?:pub(?:\([^)]*\))?\s+)?(?P<name>[A-Za-z0-9_]*PAGE_SIZE[A-Za-z0-9_]*|[A-Za-z0-9_]*PAGE_MASK[A-Za-z0-9_]*)"
    r"\s*(?::\s*[^=;]+)?=\s*~?\s*\(?\s*(?:4096|0[xX]1000|4095|0[xX]0*[fF]{3}|1\s*<<\s*12)(?:[uUiI](?:size|32|64))?\b"
)

_RUST_SHIFT_RE = re.compile(
    r"\b(?:const|static)\s+(?:pub(?:\([^)]*\))?\s+)?(?P<name>[A-Za-z0-9_]*PAGE_SHIFT[A-Za-z0-9_]*)"
    r"\s*(?::\s*[^=;]+)?=\s*12(?:[uUiI](?:size|32|64))?\b"
)

_CPP_CONST_RE = re.compile(
    r"\b(?:constexpr|const)\s+[A-Za-z0-9_:\s\*<>]+?\b(?P<name>[A-Za-z0-9_]*page_?size[A-Za-z0-9_]*)\s*"
    r"=\s*\(?\s*(?:4096|0[xX]1000|4095|0[xX]0*[fF]{3}|1\s*<<\s*12)(?:[uUlL]{0,3})?\b",
    re.IGNORECASE,
)

_MEM_API_CALL_RE = re.compile(rf"\b(?P<api>{_MEM_API_NAMES})\s*\(")
_DIRECT_LITERAL_RE = re.compile(rf"(?<![A-Za-z0-9_\.])(?P<lit>{_PAGE_CONST_VAL})")

_SHIFT_MASK_RE = re.compile(
    r"(?P<op>>>[ \t]*12\b|<<[ \t]*12\b|"
    r"&[ \t]*~[ \t]*(?:4095|0[xX]0*[fF]{3}|4096[ \t]*-[ \t]*1|0[xX]1000[ \t]*-[ \t]*1)[uUlL]{0,3}\b|"
    r"&[ \t]*(?:4095|0[xX]0*[fF]{3}|4096[ \t]*-[ \t]*1|0[xX]1000[ \t]*-[ \t]*1)[uUlL]{0,3}\b|"
    r"[/\%][ \t]*(?:4096|0[xX]1000)[uUlL]{0,3}\b)"
)

_PAGE_CONTEXT_RE = re.compile(
    r"(?i)\b(?:page|pages|pg|pgsz|buf|buffer|mem|memory|mmap|munmap|mprotect|madvise|"
    r"align|aligned|alignment|offset|off|addr|address|size|len|length|alloc|stride|ring|frame|slab|arena)\w*"
)

_RUNTIME_PAGE_QUERY_RE = re.compile(
    r"\b(?:sysconf\s*\(\s*_SC_PAGE_?SIZE\s*\)|getpagesize\s*\(\s*\)|getauxval\s*\(\s*AT_PAGESZ\s*\))"
)

# Build configuration patterns
_FLEX_ON_RE = re.compile(
    r"(?i)(?:ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES|APP_SUPPORT_FLEXIBLE_PAGE_SIZES)\s*(?:=|:=|\s)\s*(?:ON|TRUE|1)\b"
)
_FLEX_OFF_RE = re.compile(
    r"(?i)(?:ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES|APP_SUPPORT_FLEXIBLE_PAGE_SIZES)\s*(?:=|:=|\s)\s*(?:OFF|FALSE|0)\b"
)
_MAX_PAGE_16K_RE = re.compile(r"(?i)max-page-size[=,\s]+(?:16384|0x4000|65536|0x10000)\b")
_MAX_PAGE_SMALL_RE = re.compile(r"(?i)max-page-size[=,\s]+(?P<val>0x[0-9a-f]+|\d+)\b")
_CMAKE_NATIVE_RE = re.compile(r"(?i)\b(?:add_library|add_executable)\s*\(")
_GRADLE_NATIVE_RE = re.compile(r"(?i)\b(?:externalNativeBuild|ndkBuild)\b")
_NDK_VER_GRADLE_RE = re.compile(r"""(?i)\bndkVersion\s*(?:=|:)?\s*["'](?P<ver>(?P<maj>\d+)\.\d+(?:\.\d+)?)["']""")
_NDK_VER_TOML_RE = re.compile(r"""(?i)\bndk\s*=\s*["'](?P<ver>(?P<maj>\d+)\.\d+(?:\.\d+)?)["']""")
_NDK_VER_PROP_RE = re.compile(r"""(?im)^[ \t]*android\.ndkVersion\s*=\s*(?P<ver>(?P<maj>\d+)\.\d+(?:\.\d+)?)""")


def strip_c_like_comments_and_strings(text: str, *, is_rust: bool = False) -> str:
    """Strip //, /* */, and string/char literal bodies while strictly preserving line numbers."""
    out: list[str] = []
    n = len(text)
    i = 0

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Line comment //
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        # C++ raw string R"delim(...)delim"
        if not is_rust and ch == "R" and nxt == '"':
            j = i + 2
            while j < n and text[j] not in ("(", "\n") and (j - (i + 2)) <= 16:
                j += 1
            if j < n and text[j] == "(":
                delim = text[i + 2 : j]
                end_marker = ")" + delim + '"'
                out.append('""')
                close = text.find(end_marker, j + 1)
                if close == -1:
                    for c in text[j + 1 :]:
                        out.append("\n" if c == "\n" else " ")
                    break
                for c in text[j + 1 : close + len(end_marker)]:
                    out.append("\n" if c == "\n" else " ")
                i = close + len(end_marker)
                continue

        # Rust raw string r#"..."# or r"..."
        if is_rust and ch == "r" and (nxt == '"' or nxt == "#"):
            hashes = 0
            j = i + 1
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                end_marker = '"' + ("#" * hashes)
                out.append('""')
                close = text.find(end_marker, j + 1)
                if close == -1:
                    for c in text[j + 1 :]:
                        out.append("\n" if c == "\n" else " ")
                    break
                for c in text[j + 1 : close + len(end_marker)]:
                    out.append("\n" if c == "\n" else " ")
                i = close + len(end_marker)
                continue

        # Regular string literal "..."
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == '"':
                    out.append('"')
                    i += 1
                    break
                out.append("\n" if c == "\n" else " ")
                i += 1
            continue

        # Character literal '...' (avoid consuming Rust lifetimes like 'a)
        if ch == "'":
            if is_rust:
                is_char = False
                if i + 2 < n and text[i + 1] == "\\":
                    is_char = True
                elif i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n":
                    is_char = True
                if not is_char:
                    out.append(ch)
                    i += 1
                    continue
            out.append("'")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if text[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if c == "'":
                    out.append("'")
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def strip_hash_comments(text: str) -> str:
    """Strip # line comments in CMake/Makefile/properties/TOML while preserving quotes & newlines."""
    lines_out: list[str] = []
    for line in text.splitlines(keepends=True):
        in_single = False
        in_double = False
        escaped = False
        buf: list[str] = []
        for idx, ch in enumerate(line):
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if ch == "\\" and (in_double or in_single):
                buf.append(ch)
                escaped = True
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
                continue
            if ch == "#" and not in_double and not in_single:
                newline = "\n" if line.endswith("\n") else ""
                buf.append(" " * (len(line) - idx - len(newline)) + newline)
                break
            buf.append(ch)
        lines_out.append("".join(buf))
    return "".join(lines_out)


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet_at(orig_lines: list[str], line_no: int) -> str:
    if 1 <= line_no <= len(orig_lines):
        raw = orig_lines[line_no - 1].strip()
        if len(raw) > 160:
            raw = raw[:157] + "..."
        return redact_text(raw, scrub_secret_tokens=True)
    return ""


def _extract_balanced_call_args(text: str, open_paren_idx: int, max_len: int = 500) -> str:
    depth = 1
    i = open_paren_idx + 1
    end = min(len(text), open_paren_idx + max_len)
    while i < end and depth > 0:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : i]
        i += 1
    return text[open_paren_idx + 1 : end]


def is_source_file(path: Path) -> bool:
    return path.suffix.lower() in SOURCE_EXTENSIONS


def is_build_file(path: Path) -> bool:
    name = path.name.lower()
    return name in BUILD_FILENAMES or path.suffix.lower() == ".cmake"


def scan_source_text(text: str, display_path: str, *, is_rust: bool = False) -> list[Finding]:
    """Scan a single C/C++/header/Rust file for PT101 & PT102 traps."""
    safe_path = redact_text(display_path, scrub_secret_tokens=True)
    cleaned = strip_c_like_comments_and_strings(text, is_rust=is_rust)
    orig_lines = text.splitlines()
    clean_lines = cleaned.splitlines()
    has_runtime_query = bool(_RUNTIME_PAGE_QUERY_RE.search(cleaned))

    findings: list[Finding] = []
    pt101_lines: set[int] = set()
    pt102_lines: set[int] = set()

    # PT101: Hardcoded macros / constants
    macro_patterns = (_RUST_CONST_RE, _RUST_SHIFT_RE) if is_rust else (_MACRO_PAGE_RE, _MACRO_SHIFT_RE, _CPP_CONST_RE)
    for pat in macro_patterns:
        for match in pat.finditer(cleaned):
            line_no = _line_number_at(cleaned, match.start())
            if line_no in pt101_lines:
                continue
            pt101_lines.add(line_no)
            name = match.group("name")
            findings.append(
                Finding(
                    rule_id="PT101",
                    rule_name="hardcoded-page-size-constant",
                    family="PT1xx",
                    severity="high",
                    confidence="high",
                    location=f"{safe_path}:{line_no}",
                    line=line_no,
                    message=f"Hardcoded 4 KB page-size constant/macro `{name}` breaks on 16 KB Android devices.",
                    detail=f"symbol={name}, line={line_no}",
                    snippet=_snippet_at(orig_lines, line_no),
                    remediation="Replace with a runtime lookup: `static const size_t kPageSize = (size_t)sysconf(_SC_PAGESIZE);`.",
                )
            )

    # PT101: Direct 4096/0x1000/4095/0xfff passed to memory APIs
    for call in _MEM_API_CALL_RE.finditer(cleaned):
        api_name = call.group("api")
        open_idx = call.end() - 1
        args_text = _extract_balanced_call_args(cleaned, open_idx)
        lit_match = _DIRECT_LITERAL_RE.search(args_text)
        if lit_match is None:
            continue
        abs_pos = open_idx + 1 + lit_match.start()
        line_no = _line_number_at(cleaned, abs_pos)
        if line_no in pt101_lines:
            continue
        pt101_lines.add(line_no)
        lit = lit_match.group("lit")
        findings.append(
            Finding(
                rule_id="PT101",
                rule_name="memory-api-hardcoded-literal",
                family="PT1xx",
                severity="high",
                confidence="high",
                location=f"{safe_path}:{line_no}",
                line=line_no,
                message=f"Hardcoded page literal `{lit}` passed directly to `{api_name}(...)`.",
                detail=f"api={api_name}, literal={lit}, line={line_no}",
                snippet=_snippet_at(orig_lines, line_no),
                remediation=(
                    f"Query page size dynamically (`sysconf(_SC_PAGESIZE)`) and round `{api_name}` "
                    "length/alignment arguments using that runtime value."
                ),
            )
        )

    # PT102: Manual page-shift / mask / division arithmetic near page/buffer/memory keywords
    for match in _SHIFT_MASK_RE.finditer(cleaned):
        line_no = _line_number_at(cleaned, match.start())
        if line_no in pt102_lines:
            continue
        ctx_start = max(0, line_no - 3)
        ctx_end = min(len(clean_lines), line_no + 2)
        window = "\n".join(clean_lines[ctx_start:ctx_end])
        if not _PAGE_CONTEXT_RE.search(window):
            continue
        pt102_lines.add(line_no)
        op_text = " ".join(match.group("op").split())
        sev = "medium" if has_runtime_query else "high"
        missing_note = "" if has_runtime_query else " File also lacks `sysconf(_SC_PAGESIZE)`/`getpagesize()`."
        findings.append(
            Finding(
                rule_id="PT102",
                rule_name="manual-page-bit-arithmetic",
                family="PT1xx",
                severity=sev,
                confidence="medium" if has_runtime_query else "high",
                location=f"{safe_path}:{line_no}",
                line=line_no,
                message=f"Manual 4 KB page-shift/mask arithmetic (`{op_text}`) near memory/buffer context.{missing_note}",
                detail=f"operator={op_text}, has_runtime_page_query={has_runtime_query}, line={line_no}",
                snippet=_snippet_at(orig_lines, line_no),
                remediation=(
                    "Compute alignments dynamically using `const size_t ps = (size_t)sysconf(_SC_PAGESIZE); "
                    "size_t aligned = (n + ps - 1) & ~(ps - 1);`."
                ),
            )
        )

    # PT102: Flag missing sysconf(_SC_PAGESIZE)/getpagesize() when PT101 hardcoded constants appear
    if pt101_lines and not has_runtime_query:
        first_line = min(pt101_lines)
        findings.append(
            Finding(
                rule_id="PT102",
                rule_name="missing-runtime-page-query",
                family="PT1xx",
                severity="medium",
                confidence="medium",
                location=f"{safe_path}:{first_line}",
                line=first_line,
                message=(
                    "File contains hardcoded 4 KB page-size constant(s) but never calls "
                    "`sysconf(_SC_PAGESIZE)`, `getpagesize()`, or `getauxval(AT_PAGESZ)`."
                ),
                detail=f"pt101_hit_lines={sorted(pt101_lines)}, has_runtime_page_query=False",
                snippet=_snippet_at(orig_lines, first_line),
                remediation="Introduce a cached helper calling `sysconf(_SC_PAGESIZE)` and remove hardcoded 4096 constants.",
            )
        )

    return findings


def scan_build_files(files: list[tuple[Path, str]]) -> list[Finding]:
    """Scan CMake/Makefile/Gradle/properties/TOML build configs for PT103 risks."""
    findings: list[Finding] = []
    project_has_16k_flag = False
    cleaned_entries: list[tuple[str, str, str, list[str]]] = []

    for path, text in files:
        name = path.name.lower()
        display = format_display_path(path)
        if name in ("build.gradle", "build.gradle.kts"):
            cleaned = _strip_gradle_comments_only(text)
        else:
            cleaned = strip_hash_comments(text)

        if _FLEX_ON_RE.search(cleaned) or _MAX_PAGE_16K_RE.search(cleaned):
            project_has_16k_flag = True
        cleaned_entries.append((name, display, cleaned, text.splitlines()))

    for name, display, cleaned, orig_lines in cleaned_entries:
        # Explicit opt-out flags
        for match in _FLEX_OFF_RE.finditer(cleaned):
            line_no = _line_number_at(cleaned, match.start())
            findings.append(
                Finding(
                    rule_id="PT103",
                    rule_name="flexible-page-size-disabled",
                    family="PT1xx",
                    severity="medium",
                    confidence="high",
                    location=f"{display}:{line_no}",
                    line=line_no,
                    message="Build configuration explicitly disables flexible 16 KB page sizes.",
                    detail=f"matched={match.group(0).strip()}",
                    snippet=_snippet_at(orig_lines, line_no),
                    remediation="Set `ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` (CMake) or `APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true` (ndk-build).",
                )
            )

        # Explicit max-page-size < 16384
        for match in _MAX_PAGE_SMALL_RE.finditer(cleaned):
            raw_val = match.group("val")
            try:
                page_val = int(raw_val, 0)
            except ValueError:
                continue
            if page_val < 16384:
                line_no = _line_number_at(cleaned, match.start())
                findings.append(
                    Finding(
                        rule_id="PT103",
                        rule_name="max-page-size-under-16k",
                        family="PT1xx",
                        severity="medium",
                        confidence="high",
                        location=f"{display}:{line_no}",
                        line=line_no,
                        message=f"Linker `max-page-size={page_val}` is smaller than 16384 bytes.",
                        detail=f"max_page_size={page_val}",
                        snippet=_snippet_at(orig_lines, line_no),
                        remediation="Pass `-Wl,-z,max-page-size=16384` (and `-Wl,-z,common-page-size=16384` for LLD).",
                    )
                )

        # Pinned NDK < 27
        ndk_patterns = []
        if name in ("build.gradle", "build.gradle.kts"):
            ndk_patterns.append(_NDK_VER_GRADLE_RE)
        elif name == "libs.versions.toml":
            ndk_patterns.append(_NDK_VER_TOML_RE)
        elif name == "gradle.properties":
            ndk_patterns.append(_NDK_VER_PROP_RE)

        for pat in ndk_patterns:
            for match in pat.finditer(cleaned):
                maj = int(match.group("maj"))
                if maj < 27:
                    line_no = _line_number_at(cleaned, match.start())
                    ver = match.group("ver")
                    findings.append(
                        Finding(
                            rule_id="PT103",
                            rule_name="ndk-version-below-27",
                            family="PT1xx",
                            severity="medium",
                            confidence="high",
                            location=f"{display}:{line_no}",
                            line=line_no,
                            message=f"Pinned Android NDK `{ver}` is older than r27 (16 KB flexible page-size support).",
                            detail=f"ndk_version={ver}, major={maj}, recommended>=28",
                            snippet=_snippet_at(orig_lines, line_no),
                            remediation="Upgrade to NDK r28+ (16 KB alignment by default) or NDK r27+ with flexible page-size flags.",
                        )
                    )

        # Missing 16 KB flag in native build definitions when project does not configure it elsewhere
        if not project_has_16k_flag:
            if name == "cmakelists.txt" and _CMAKE_NATIVE_RE.search(cleaned):
                line_no = _line_number_at(cleaned, _CMAKE_NATIVE_RE.search(cleaned).start())  # type: ignore[union-attr]
                findings.append(
                    Finding(
                        rule_id="PT103",
                        rule_name="cmake-missing-16k-flag",
                        family="PT1xx",
                        severity="medium",
                        confidence="medium",
                        location=f"{display}:{line_no}",
                        line=line_no,
                        message=(
                            "CMakeLists.txt defines native target(s) without `ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` "
                            "or `-Wl,-z,max-page-size=16384` in scanned build files."
                        ),
                        detail="project_has_16k_flag=False",
                        snippet=_snippet_at(orig_lines, line_no),
                        remediation=(
                            "Add `target_link_options(<target> PRIVATE \"LINKER:-z,max-page-size=16384\")` "
                            "or pass `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` in Gradle."
                        ),
                    )
                )
            elif name == "application.mk":
                findings.append(
                    Finding(
                        rule_id="PT103",
                        rule_name="ndk-build-missing-16k-flag",
                        family="PT1xx",
                        severity="medium",
                        confidence="medium",
                        location=f"{display}:1",
                        line=1,
                        message="Application.mk is missing `APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true` or `max-page-size=16384`.",
                        detail="project_has_16k_flag=False",
                        snippet=_snippet_at(orig_lines, 1),
                        remediation="Add `APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true` to Application.mk (NDK r27+).",
                    )
                )
            elif name in ("build.gradle", "build.gradle.kts") and _GRADLE_NATIVE_RE.search(cleaned):
                m = _GRADLE_NATIVE_RE.search(cleaned)
                line_no = _line_number_at(cleaned, m.start()) if m else 1
                findings.append(
                    Finding(
                        rule_id="PT103",
                        rule_name="gradle-missing-16k-flag",
                        family="PT1xx",
                        severity="medium",
                        confidence="medium",
                        location=f"{display}:{line_no}",
                        line=line_no,
                        message=(
                            "Gradle native build block lacks `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON` "
                            "or `-Wl,-z,max-page-size=16384`."
                        ),
                        detail="project_has_16k_flag=False",
                        snippet=_snippet_at(orig_lines, line_no),
                        remediation="Add `arguments += \"-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON\"` or upgrade to NDK r28+.",
                    )
                )

    return findings


def _strip_gradle_comments_only(text: str) -> str:
    """Strip // and /* */ comments while preserving string literals (so Gradle flags stay visible)."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_single = False
    in_double = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if not in_single and not in_double:
            if ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
                continue
            if ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                while i < n:
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        out.append("  ")
                        i += 2
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        if ch == "\\" and (in_single or in_double) and i + 1 < n:
            out.append(ch)
            out.append(text[i + 1])
            i += 2
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "'" and not in_double:
            in_single = not in_single
        out.append(ch)
        i += 1
    return "".join(out)
