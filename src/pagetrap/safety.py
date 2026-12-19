"""Fail-closed safety guards, bounded ZIP/file reads, create-only outputs, and mandatory redaction."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import os
from pathlib import Path
import posixpath
import re
import stat
from typing import Any
import zipfile

from pagetrap.errors import UnableError

DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024  # 256 MiB cap per input file / standalone binary
DEFAULT_MAX_ENTRIES = 10_000  # Max ZIP members or directory files visited
MAX_ZIP_DECOMPRESSION_RATIO = 20
MAX_ZIP_DECOMPRESSION_FLOOR_BYTES = 512 * 1024  # 512 KiB floor before ratio check engages
MAX_TOTAL_EXTRACTED_FLOOR_BYTES = 16 * 1024 * 1024  # 16 MiB floor for total extracted bytes

_WIN_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_ZIP_SYMLINK_MODE = 0o120000

_HOST_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\\s\"',;<>|]+"),
    re.compile(r"(?i)[A-Za-z]:/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/Users/[^/\s\"',;<>|]+"),
    re.compile(r"/home/[^/\s\"',;<>|]+"),
)

_SECRET_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"github_pat_[A-Za-z0-9_]{6,}|"
    r"gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"sk-[A-Za-z0-9._-]{6,}|"
    r"AKIA[0-9A-Z]{8,}|"
    r"ASIA[0-9A-Z]{8,}|"
    r"AIza[0-9A-Za-z_-]{8,}|"
    r"xox[baprs]-[0-9A-Za-z-]{6,}"
    r")(?![A-Za-z0-9_-])"
)

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


@lru_cache(maxsize=1)
def _runtime_home_variants() -> tuple[str, ...]:
    """Return concrete non-root home directory strings for runtime redaction."""
    try:
        home = Path.home()
    except RuntimeError:
        return ()
    variants: list[str] = []
    for candidate in (str(home), home.as_posix()):
        cleaned = candidate.rstrip("\\/")
        if len(cleaned) >= 4 and cleaned not in variants:
            variants.append(cleaned)
    return tuple(variants)


def redact_host_paths(text: str) -> str:
    """Replace OS user home paths (`C:\\Users\\*`, `D:/Users/*`, `/Users/*`, `/home/*`) with `<USER_HOME>`."""
    out = text
    for home_str in _runtime_home_variants():
        if home_str in out:
            out = out.replace(home_str, "<USER_HOME>")
    for pattern in _HOST_PATH_PATTERNS:
        out = pattern.sub("<USER_HOME>", out)
    return out


def scrub_secrets(text: str) -> str:
    """Replace recognized secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`) with `<REDACTED_SECRET>`."""
    if len(text) < 8:
        return text
    return _SECRET_PREFIX_RE.sub("<REDACTED_SECRET>", text)


def redact_text(text: str, scrub_secret_tokens: bool = True) -> str:
    """Deterministically redact host user paths and secret tokens from a string."""
    out = redact_host_paths(text)
    if scrub_secret_tokens:
        out = scrub_secrets(out)
    return out


def redact_data(value: Any, scrub_secret_tokens: bool = True) -> Any:
    """Recursively redact strings in JSON-compatible Python data structures."""
    if isinstance(value, str):
        return redact_text(value, scrub_secret_tokens=scrub_secret_tokens)
    if isinstance(value, list):
        return [redact_data(item, scrub_secret_tokens=scrub_secret_tokens) for item in value]
    if isinstance(value, dict):
        return {
            (redact_text(k, scrub_secret_tokens=scrub_secret_tokens) if isinstance(k, str) else k): redact_data(
                v, scrub_secret_tokens=scrub_secret_tokens
            )
            for k, v in value.items()
        }
    return value


def format_display_path(path: Path | str) -> str:
    """Format a path safely for CLI output and reports with host-path & secret redaction."""
    raw = path.as_posix() if isinstance(path, Path) else str(path).replace("\\", "/")
    return redact_text(raw, scrub_secret_tokens=True)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if path is a POSIX symlink or Windows reparse point/junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _WIN_REPARSE_ATTR)


def reject_path_traversal(raw_path: str | Path, label: str = "path") -> Path:
    """Reject empty strings, NUL bytes, and explicit `..` traversal components."""
    text = str(raw_path)
    if not text or "\x00" in text:
        raise UnableError("E_PATH_TRAVERSAL", f"Invalid empty or NUL-containing {label}.")
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    if ".." in segments:
        raise UnableError(
            "E_PATH_TRAVERSAL",
            f"Refusing path traversal (`..`) in {label}: {format_display_path(text)}",
        )
    return Path(text)


def check_not_symlink(path: Path, label: str = "path") -> None:
    """Reject symlinks and Windows reparse points/junctions explicitly."""
    if is_symlink_or_reparse_point(path):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )


def is_within_root(path: Path, root: Path) -> bool:
    """Return True if path stays strictly inside root with no symlink/reparse escape."""
    abs_root = Path(os.path.abspath(str(root)))
    abs_path = Path(os.path.abspath(str(path)))
    norm_root = os.path.normcase(str(abs_root))
    norm_path = os.path.normcase(str(abs_path))
    try:
        if os.path.commonpath([norm_root, norm_path]) != norm_root:
            return False
    except ValueError:
        return False

    rel = Path(os.path.relpath(str(abs_path), str(abs_root)))
    if rel.parts and rel.parts[0] == "..":
        return False

    cur = abs_root
    for part in rel.parts:
        if part == ".":
            continue
        cur = cur / part
        if is_symlink_or_reparse_point(cur):
            return False
    return True


def read_bytes_bounded(
    raw_path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    root: Path | None = None,
    label: str = "input file",
) -> tuple[Path, bytes]:
    """Validate and read a regular, non-symlink file strictly bounded by max_bytes."""
    if max_bytes <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-file-bytes must be positive, got {max_bytes}.")

    path = reject_path_traversal(raw_path, label=label)
    check_not_symlink(path, label=label)

    if root is not None and not is_within_root(path, root):
        raise UnableError(
            "E_PATH_TRAVERSAL",
            f"Refusing {label} outside root boundary: {format_display_path(path)}",
        )

    if not os.path.lexists(path):
        raise UnableError("E_FILE_NOT_FOUND", f"Missing {label}: {format_display_path(path)}")

    try:
        st = os.lstat(path)
    except OSError as exc:
        raise UnableError("E_FILE_UNREADABLE", f"Cannot stat {label} {format_display_path(path)}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(path)}",
        )

    if not stat.S_ISREG(st.st_mode):
        raise UnableError("E_NOT_A_FILE", f"Expected a regular file for {label}: {format_display_path(path)}")

    if st.st_size > max_bytes:
        raise UnableError(
            "E_FILE_TOO_LARGE",
            f"{label} exceeds --max-file-bytes ({st.st_size} > {max_bytes} bytes): {format_display_path(path)}",
        )

    try:
        chunks: list[bytes] = []
        total = 0
        chunk_size = min(1024 * 1024, max_bytes + 1)
        with open(path, "rb") as handle:
            while True:
                remaining = (max_bytes + 1) - total
                if remaining <= 0:
                    break
                block = handle.read(min(chunk_size, remaining))
                if not block:
                    break
                chunks.append(block)
                total += len(block)
                if total > max_bytes:
                    raise UnableError(
                        "E_FILE_TOO_LARGE",
                        f"{label} exceeds --max-file-bytes ({max_bytes} bytes): {format_display_path(path)}",
                    )
        data = b"".join(chunks)
    except UnableError:
        raise
    except OSError as exc:
        raise UnableError("E_FILE_UNREADABLE", f"Cannot read {label} {format_display_path(path)}: {exc}") from exc

    return path, data


def validate_zip_member_name(name: str) -> str:
    """Reject zip-slip, absolute paths, drive prefixes, and NUL bytes; return normalized POSIX name."""
    if not name or "\x00" in name:
        raise UnableError("E_ZIP_SLIP", "Refusing empty or NUL-containing ZIP member name.")
    if name.startswith("/") or name.startswith("\\") or _DRIVE_PREFIX_RE.match(name):
        raise UnableError("E_ZIP_SLIP", f"Refusing absolute ZIP member path: {redact_text(name)}")
    raw_segments = re.split(r"[\\/]+", name)
    if ".." in raw_segments:
        raise UnableError("E_ZIP_SLIP", f"Refusing zip-slip member path (`..`): {redact_text(name)}")
    unix_path = name.replace("\\", "/")
    normalized = posixpath.normpath(unix_path)
    if normalized.startswith("/") or normalized == ".." or normalized.startswith("../"):
        raise UnableError("E_ZIP_SLIP", f"Refusing escaping ZIP member path: {redact_text(name)}")
    return normalized


def validate_zip_archive_entries(
    zf: zipfile.ZipFile,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    archive_label: str = "archive",
) -> list[tuple[zipfile.ZipInfo, str]]:
    """Validate member count, zip-slip paths, duplicate/colliding names, symlinks, and encryption flags."""
    if max_entries <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-entries must be positive, got {max_entries}.")

    infos = zf.infolist()
    if len(infos) > max_entries:
        raise UnableError(
            "E_TOO_MANY_ENTRIES",
            f"{archive_label} exceeds --max-entries ({len(infos)} > {max_entries}).",
        )

    seen_exact: set[str] = set()
    seen_folded: set[str] = set()
    validated: list[tuple[zipfile.ZipInfo, str]] = []

    for info in infos:
        norm = validate_zip_member_name(info.filename)
        is_dir = info.is_dir()
        if not is_dir:
            if norm in seen_exact or norm.lower() in seen_folded:
                raise UnableError(
                    "E_ZIP_DUPLICATE_MEMBER",
                    f"Refusing duplicate or colliding ZIP member in {archive_label}: {redact_text(norm)}",
                )
            seen_exact.add(norm)
            seen_folded.add(norm.lower())

        mode = (info.external_attr >> 16) & 0o170000
        if mode == _ZIP_SYMLINK_MODE:
            raise UnableError(
                "E_SYMLINK_REJECTED",
                f"Refusing symlink ZIP member in {archive_label}: {redact_text(norm)}",
            )

        if info.flag_bits & 0x1:
            raise UnableError(
                "E_ZIP_ENCRYPTED",
                f"Refusing encrypted ZIP member in {archive_label}: {redact_text(norm)}",
            )

        validated.append((info, norm))

    return validated


def read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    norm_name: str,
    max_member_bytes: int,
    archive_size_bytes: int,
    cumulative_bytes_so_far: int,
    max_total_bytes: int,
) -> bytes:
    """Decompress a single ZIP member with hard per-member, ratio, and cumulative bounds."""
    compressed = max(info.compress_size, 1)
    ratio_limit = max(MAX_ZIP_DECOMPRESSION_FLOOR_BYTES, compressed * MAX_ZIP_DECOMPRESSION_RATIO)
    effective_cap = min(max_member_bytes, ratio_limit)

    if info.file_size > max_member_bytes:
        raise UnableError(
            "E_ZIP_BOMB",
            f"ZIP member exceeds --max-file-bytes ({info.file_size} > {max_member_bytes}): {redact_text(norm_name)}",
        )
    if info.file_size > MAX_ZIP_DECOMPRESSION_FLOOR_BYTES and (info.file_size / compressed) > MAX_ZIP_DECOMPRESSION_RATIO:
        raise UnableError(
            "E_ZIP_BOMB",
            f"ZIP member decompression ratio exceeds safety bound ({info.file_size}/{compressed} bytes): "
            f"{redact_text(norm_name)}",
        )

    chunks: list[bytes] = []
    total = 0
    try:
        with zf.open(info, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > effective_cap:
                    if total > max_member_bytes:
                        raise UnableError(
                            "E_ZIP_BOMB",
                            f"Decompressed ZIP member exceeds --max-file-bytes ({max_member_bytes}): "
                            f"{redact_text(norm_name)}",
                        )
                    raise UnableError(
                        "E_ZIP_BOMB",
                        f"Decompressed ZIP member exceeds amplification safety bound "
                        f"(>{MAX_ZIP_DECOMPRESSION_RATIO}x over {MAX_ZIP_DECOMPRESSION_FLOOR_BYTES} bytes, "
                        f"archive={archive_size_bytes} bytes): {redact_text(norm_name)}",
                    )
                if cumulative_bytes_so_far + total > max_total_bytes:
                    raise UnableError(
                        "E_ZIP_BOMB",
                        f"Cumulative decompressed archive bytes exceed safety bound ({max_total_bytes}).",
                    )
                chunks.append(chunk)
    except UnableError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, OSError, EOFError) as exc:
        raise UnableError(
            "E_CORRUPT_ARCHIVE",
            f"Failed to read ZIP member {redact_text(norm_name)}: {exc}",
        ) from exc

    return b"".join(chunks)


def check_safe_parent(path: Path, label: str = "output") -> None:
    """Ensure the immediate parent is not a symlink/reparse point and not an existing file."""
    parent = path.parent
    if is_symlink_or_reparse_point(parent):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point parent directory for {label}: {format_display_path(parent)}",
        )
    if parent.exists() and not parent.is_dir():
        raise UnableError(
            "E_OUTPUT_PARENT_INVALID",
            f"Output parent exists and is not a directory: {format_display_path(parent)}",
        )


def create_output_dir(raw_path: str | Path) -> Path:
    """Create a brand-new output directory; refuses traversal, symlinks, or ANY existing path."""
    path = reject_path_traversal(raw_path, label="output directory")
    check_not_symlink(path, label="output directory")
    check_safe_parent(path, label="output directory")
    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        )
    try:
        path.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to write into existing output path: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_CREATE_FAILED",
            f"Failed to create directory {format_display_path(path)}: {exc}",
        ) from exc
    return path


def write_create_only_file(path: Path, content: str) -> Path:
    """Write a brand-new UTF-8 file safely; refuses existing files and symlinks."""
    check_not_symlink(path, label="output file")
    check_safe_parent(path, label="output file")

    if os.path.lexists(path):
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        )

    payload = content.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(path), flags, 0o644)
    except FileExistsError as exc:
        raise UnableError(
            "E_OUTPUT_EXISTS",
            f"Refusing to overwrite existing output file: {format_display_path(path)}",
        ) from exc
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to create {format_display_path(path)}: {exc}",
        ) from exc

    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        raise UnableError(
            "E_OUTPUT_WRITE_FAILED",
            f"Failed to write {format_display_path(path)}: {exc}",
        ) from exc

    return path


def walk_directory_safe(
    raw_dir: str | Path,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    label: str = "directory",
) -> tuple[Path, list[Path]]:
    """Validate and walk a directory deterministically, rejecting symlinks/reparse points and bounds overflow."""
    if max_entries <= 0:
        raise UnableError("E_INVALID_ARGS", f"--max-entries must be positive, got {max_entries}.")

    root = reject_path_traversal(raw_dir, label=label)
    check_not_symlink(root, label=label)
    if not os.path.lexists(root):
        raise UnableError("E_FILE_NOT_FOUND", f"Missing {label}: {format_display_path(root)}")
    try:
        st = os.lstat(root)
    except OSError as exc:
        raise UnableError("E_FILE_UNREADABLE", f"Cannot stat {label} {format_display_path(root)}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _WIN_REPARSE_ATTR):
        raise UnableError(
            "E_SYMLINK_REJECTED",
            f"Refusing symlink or reparse point for {label}: {format_display_path(root)}",
        )
    if not stat.S_ISDIR(st.st_mode):
        raise UnableError("E_NOT_A_DIR", f"Expected a directory for {label}: {format_display_path(root)}")

    collected: list[Path] = []
    seen_entries = 0
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "node_modules", ".gradle"}

    def _visit(current: Path) -> None:
        nonlocal seen_entries
        try:
            with os.scandir(current) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            raise UnableError(
                "E_FILE_UNREADABLE",
                f"Cannot list {label} {format_display_path(current)}: {exc}",
            ) from exc

        for entry in entries:
            child = Path(entry.path)
            # Check symlink/reparse point BEFORE skipping or descending
            if is_symlink_or_reparse_point(child):
                raise UnableError(
                    "E_SYMLINK_REJECTED",
                    f"Refusing symlink or reparse point inside {label}: {format_display_path(child)}",
                )
            seen_entries += 1
            if seen_entries > max_entries:
                raise UnableError(
                    "E_TOO_MANY_ENTRIES",
                    f"{label} exceeds --max-entries ({max_entries}): {format_display_path(root)}",
                )
            if entry.is_dir(follow_symlinks=False):
                if entry.name in skip_dirs:
                    continue
                _visit(child)
            elif entry.is_file(follow_symlinks=False):
                collected.append(child)

    _visit(root)
    return root, collected
