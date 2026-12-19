"""Command-line interface for pagetrap with strict three-state exit contract (0 / 1 / 2)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from pagetrap import __version__
from pagetrap.errors import PagetrapError, UnableError
from pagetrap.reporter import write_report_bundle
from pagetrap.safety import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_FILE_BYTES,
    redact_data,
    redact_text,
)
from pagetrap.scanner import scan_target


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser raising UnableError so invalid CLI arguments strictly exit 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise UnableError("E_INVALID_ARGS", message)


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="pagetrap",
        description=(
            "Android 16 KB PAGE_SIZE=4096 hardcoding & binary/source runtime trap static scanner CLI "
            "(catching traps that pass readelf / PT_LOAD p_align >= 16384 checks)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"pagetrap {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser(
        "scan",
        help="Scan a .so, .aar, .apk, .aab, or source directory for Android 16 KB runtime traps (PT1xx/PT2xx).",
    )
    p_scan.add_argument("target", help="Path to .so, .aar, .apk, .aab, or source directory.")
    p_scan.add_argument(
        "--src",
        default=None,
        help="Optional companion JNI C/C++/Rust/CMake source directory to scan alongside the binary target.",
    )
    p_scan.add_argument(
        "--out",
        default=None,
        help="Create-only directory for PT3xx reports: report.json, report.md, and zero-script CSP report.html.",
    )
    p_scan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format on stdout (default: text).",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="medium",
        help="Minimum severity triggering exit code 1 (default: medium).",
    )
    p_scan.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help=f"Maximum allowed file size in bytes (default: {DEFAULT_MAX_FILE_BYTES}).",
    )
    p_scan.add_argument(
        "--max-entries",
        type=int,
        default=DEFAULT_MAX_ENTRIES,
        help=f"Maximum ZIP members or directory entries inspected (default: {DEFAULT_MAX_ENTRIES}).",
    )
    return parser


def _print_json(obj: dict[str, Any], stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    safe = redact_data(obj, scrub_secret_tokens=True)
    target.write(json.dumps(safe, indent=2, ensure_ascii=False) + "\n")


def _print_scan_text(report: dict[str, Any], written_files: dict[str, str] | None) -> None:
    stats = report["stats"]
    summary = report["summary"]
    tag = "PASS" if report["exit_code"] == 0 else "FAIL"

    lines = [
        (
            f"[{tag}] pagetrap scan ({report['elapsed_ms']} ms) | "
            f"target={report['target']} ({report['target_type']}) | "
            f"scope={report['scope_status']} | "
            f"elf64={stats['elf64_count']} (PT_LOAD 16K ok={stats['pt_load_aligned_elf64_count']}) | "
            f"src={stats['source_files_scanned']} build={stats['build_files_scanned']} | "
            f"blocking={summary['blocking_count']}/{summary['finding_count']} (fail-on={report['fail_on']})"
        ),
    ]
    if report["scope_status"] != "scanned":
        lines.append(f"  [SCOPE] {report['scope_note']}")

    for item in report.get("findings", []):
        lines.append(
            f"  - {item['rule_id']} [{item['severity'].upper()}] ({item['rule_name']}, conf={item['confidence']}) "
            f"@ {item['location']}"
        )
        lines.append(f"      msg : {item['message']}")
        lines.append(f"      fix : {item['remediation']}")

    if written_files:
        lines.append(f"  [REPORT] Create-only reports written: {', '.join(written_files.values())}")
    sys.stdout.write(redact_text("\n".join(lines) + "\n", scrub_secret_tokens=True))


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_target(
        args.target,
        src_dir=args.src,
        fail_on=args.fail_on,
        max_file_bytes=args.max_file_bytes,
        max_entries=args.max_entries,
    )
    written_files: dict[str, str] | None = None
    if args.out is not None:
        written_files = write_report_bundle(report, args.out)
        report["written_reports"] = written_files

    if args.format == "json":
        _print_json(report)
    else:
        _print_scan_text(report, written_files)
    return int(report["exit_code"])


def _wants_json(arg_list: list[str]) -> bool:
    for idx, tok in enumerate(arg_list):
        if tok == "--format=json":
            return True
        if tok == "--format" and idx + 1 < len(arg_list) and arg_list[idx + 1] == "json":
            return True
    return False


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (pass/version), 1 (traps found), or 2 (unable)."""
    arg_list = list(sys.argv[1:] if argv is None else argv)
    want_json = _wants_json(arg_list)
    parser = _build_parser()

    try:
        args = parser.parse_args(arg_list)
        if args.command == "scan":
            return _cmd_scan(args)
        raise UnableError("E_UNKNOWN_COMMAND", f"Unknown command: {args.command}")
    except PagetrapError as exc:
        err_payload = {
            "status": "unable",
            "exit_code": exc.exit_code,
            "error": {
                "code": exc.code,
                "message": redact_text(exc.message, scrub_secret_tokens=True),
            },
        }
        if want_json:
            _print_json(err_payload, stream=sys.stdout)
        else:
            sys.stderr.write(f"[UNABLE] {exc.code}: {err_payload['error']['message']}\n")
        return exc.exit_code
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
