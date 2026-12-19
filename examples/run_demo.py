#!/usr/bin/env python3
"""Offline end-to-end demo for pagetrap.

Demonstrates:
  1. `pagetrap scan examples/vendor-16kb-trap.aar --src examples/jni --out <new-dir>`
     - Proves `libvendortrap.so` PASSES `readelf` (`PT_LOAD p_align == 16384`),
       yet pagetrap catches ALL 6 rules (`PT101`, `PT102`, `PT103`, `PT201`, `PT202`, `PT203`)
       and emits create-only PT3xx reports (`report.json`, `report.md`, zero-script CSP `report.html`).
  2. `pagetrap scan examples/vendor-clean.aar --src examples/jni-clean`
     - Passes cleanly (exit 0, 0 findings).
  3. Create-only guard check: reusing an existing `--out` directory refuses with exit 2.

Pass `--write-assets` (requires Pillow locally) to refresh docs/assets/pagetrap-demo-*.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from pagetrap import __version__
from pagetrap.cli import main as cli_main
from pagetrap.reporter import write_report_bundle
from pagetrap.scanner import scan_target


def _build_svg(trap_rep: dict[str, Any], clean_rep: dict[str, Any]) -> str:
    t_hits = trap_rep["summary"]["finding_count"]
    t_rules = len(trap_rep["summary"]["counts_by_rule"])
    t_ms = trap_rep["elapsed_ms"]
    c_ms = clean_rep["elapsed_ms"]

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="440" viewBox="0 0 960 440" role="img" aria-label="pagetrap catches runtime 16KB traps that pass readelf vs clean AAR pass">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1020"/>
      <stop offset="100%" stop-color="#111933"/>
    </linearGradient>
    <linearGradient id="accentGreen" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#10b981"/>
      <stop offset="100%" stop-color="#34d399"/>
    </linearGradient>
    <linearGradient id="accentRed" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#ef4444"/>
      <stop offset="100%" stop-color="#f97316"/>
    </linearGradient>
  </defs>

  <rect width="960" height="440" rx="16" fill="url(#bg)"/>
  <rect x="1.5" y="1.5" width="957" height="437" rx="15" fill="none" stroke="#253252" stroke-width="2"/>

  <!-- Header -->
  <text x="36" y="48" fill="#f8fafc" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="24" font-weight="700">pagetrap</text>
  <rect x="168" y="27" width="144" height="26" rx="13" fill="#1e293b" stroke="#334155"/>
  <text x="240" y="44" text-anchor="middle" fill="#38bdf8" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace" font-size="12" font-weight="600">v{__version__}</text>
  <text x="36" y="76" fill="#94a3b8" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="14">Catch Android 16 KB PAGE_SIZE=4096 runtime &amp; source traps that PASS readelf PT_LOAD &gt;= 16384 checks</text>

  <!-- Left Panel: Trap AAR -->
  <rect x="36" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#7f1d1d" stroke-width="1.5"/>
  <rect x="52" y="118" width="276" height="24" rx="6" fill="#450a0a"/>
  <text x="190" y="134" text-anchor="middle" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="11.5" font-weight="700">READELF: PASS (PT_LOAD=16384)</text>
  <text x="52" y="170" fill="#f87171" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">FAIL (exit 1)</text>
  <rect x="278" y="146" width="162" height="28" rx="8" fill="#7f1d1d"/>
  <text x="359" y="165" text-anchor="middle" fill="#fee2e2" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">{t_rules} rules / {t_hits} hits</text>
  <text x="52" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">vendor-16kb-trap.aar + jni/ ({t_ms:.2f} ms offline)</text>

  <rect x="52" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="52" y="210" width="388" height="12" rx="6" fill="url(#accentRed)"/>

  <text x="52" y="246" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="12">PT101-102: #define 4096, mmap(...,4096), &gt;&gt;12/&amp;~4095</text>
  <text x="52" y="270" fill="#fde68a" font-family="ui-monospace, Consolas, monospace" font-size="12">PT103: CMake missing max-page-size=16384 flag</text>
  <text x="52" y="294" fill="#fca5a5" font-family="ui-monospace, Consolas, monospace" font-size="12">PT201: mmap/mprotect w/o sysconf or getpagesize</text>
  <text x="52" y="318" fill="#fde68a" font-family="ui-monospace, Consolas, monospace" font-size="12">PT202-203: RELRO overlap, je_malloc, 0x1000 imm</text>

  <!-- Center Arrow -->
  <polygon points="468,214 494,226 468,238" fill="#38bdf8"/>

  <!-- Right Panel: Clean AAR -->
  <rect x="504" y="102" width="420" height="248" rx="12" fill="#0f172a" stroke="#134e4a" stroke-width="1.5"/>
  <rect x="520" y="118" width="234" height="24" rx="6" fill="#064e3b"/>
  <text x="637" y="134" text-anchor="middle" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">CLEAN 16 KB AAR + JNI</text>
  <text x="520" y="170" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="22" font-weight="700">PASS (exit 0)</text>
  <rect x="772" y="146" width="136" height="28" rx="8" fill="#065f46"/>
  <text x="840" y="165" text-anchor="middle" fill="#ecfdf5" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="700">0 findings</text>
  <text x="520" y="192" fill="#94a3b8" font-family="ui-monospace, Consolas, monospace" font-size="12">vendor-clean.aar + jni-clean/ ({c_ms:.2f} ms offline)</text>

  <rect x="520" y="210" width="388" height="12" rx="6" fill="#1e293b"/>
  <rect x="520" y="210" width="388" height="12" rx="6" fill="url(#accentGreen)"/>

  <text x="520" y="246" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="12">Runtime sysconf(_SC_PAGESIZE) in source &amp; .dynsym</text>
  <text x="520" y="270" fill="#cbd5e1" font-family="ui-monospace, Consolas, monospace" font-size="12">PT_LOAD p_align=16384 &amp; RELRO end 0x8000 aligned</text>
  <text x="520" y="294" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12">CMake sets LINKER:-z,max-page-size=16384</text>
  <text x="520" y="318" fill="#6ee7b7" font-family="ui-monospace, Consolas, monospace" font-size="12">PT3xx create-only: JSON / MD / CSP-hardened HTML</text>

  <!-- Footer Metrics Strip -->
  <rect x="36" y="370" width="888" height="46" rx="10" fill="#0f172a" stroke="#1e293b"/>
  <text x="56" y="398" fill="#38bdf8" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Pure Python 3.11+ stdlib</text>
  <text x="242" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="260" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">0 objdump / NDK / Gradle</text>
  <text x="458" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="476" y="398" fill="#e2e8f0" font-family="ui-monospace, Consolas, monospace" font-size="12">.so / .aar / .apk / .aab / src</text>
  <text x="706" y="398" fill="#64748b" font-family="ui-monospace, Consolas, monospace" font-size="12">|</text>
  <text x="724" y="398" fill="#34d399" font-family="ui-monospace, Consolas, monospace" font-size="12" font-weight="600">Exit codes: 0 / 1 / 2</text>
</svg>
"""


def _write_demo_gif(
    gif_path: Path,
    trap_rep: dict[str, Any],
    clean_rep: dict[str, Any],
    existing_out_exit: int,
) -> None:
    """Render a crisp 15-second terminal demo GIF (1000x480, 12 frames = 15,000 ms) via Pillow."""
    from PIL import Image, ImageDraw, ImageFont

    width, height = 1000, 480
    font_candidates = [
        "C:/Windows/Fonts/consola.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]
    bold_candidates = [
        "C:/Windows/Fonts/consolab.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
        "/System/Library/Fonts/Menlo.ttc",
    ]

    def load_font(paths: list[str], size: int) -> Any:
        for fp in paths:
            if Path(fp).exists():
                return ImageFont.truetype(fp, size)
        return ImageFont.load_default()

    font = load_font(font_candidates, 14)
    font_bold = load_font(bold_candidates, 14)
    font_title = load_font(bold_candidates, 14)
    font_small = load_font(font_candidates, 13)

    t_ms = trap_rep["elapsed_ms"]
    t_hits = trap_rep["summary"]["finding_count"]
    c_ms = clean_rep["elapsed_ms"]
    counts = trap_rep["summary"]["counts_by_rule"]
    elf_audit = trap_rep["elf_audits"][0]
    imm_hits = elf_audit["text_immediate_hits"]

    c_bg = "#0b1020"
    c_chrome = "#111933"
    c_border = "#253252"
    c_text = "#e2e8f0"
    c_muted = "#94a3b8"
    c_cyan = "#38bdf8"
    c_green = "#34d399"
    c_red = "#f87171"
    c_amber = "#fbbf24"

    scene1_cmd: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ pagetrap scan examples/vendor-16kb-trap.aar --src examples/jni --out ./rep"),
    ]
    scene1_body: list[tuple[str, bool, str]] = [
        (
            c_red,
            True,
            f"[FAIL] pagetrap scan ({t_ms:.2f} ms) | elf64=1 (PT_LOAD 16K ok=1!) | blocking={t_hits}/{t_hits} (exit 1)",
        ),
        (c_red, False, f"  - PT101 [HIGH] x{counts.get('PT101', 0)}: #define VENDOR_PAGE_SIZE 4096; mmap(..., 4096, ...)"),
        (c_amber, False, f"  - PT102 [HIGH/MED] x{counts.get('PT102', 0)}: & ~4095, >> 12; missing sysconf(_SC_PAGESIZE)"),
        (c_amber, False, f"  - PT103 [MED]  x{counts.get('PT103', 0)}: CMakeLists.txt missing max-page-size=16384 flag"),
        (c_red, True, "  - PT201 [HIGH] libvendortrap.so: PASSES PT_LOAD=16384 yet NO sysconf/getpagesize!"),
        (c_amber, False, "  - PT202 [MED]  RELRO end=0x4200 overlaps writable PT_LOAD [0x4000, 0x6000)"),
        (c_amber, False, f"  - PT203 [MED]  je_malloc + jemalloc .rodata + {imm_hits} AArch64 0x1000/0xfff imm hits"),
        (c_muted, False, "    (PT201/PT203 are heuristic static checks — NOT full disassembly)"),
        (c_muted, False, "    (comment mentioning 'PAGE_SIZE 4096' safely ignored)"),
        (c_cyan, False, "  [REPORT] Create-only PT3xx: report.json, report.md, report.html (CSP, 0 scripts)"),
        (c_red, True, "$ echo $?  -> 1  (Caught runtime 16KB traps missed by readelf!)"),
    ]

    scene2: list[tuple[str, bool, str]] = [
        (c_cyan, True, "$ pagetrap scan examples/vendor-clean.aar --src examples/jni-clean"),
        (
            c_green,
            True,
            f"[PASS] pagetrap scan ({c_ms:.2f} ms) | elf64=1 (PT_LOAD 16K ok=1) | blocking=0/0 (exit 0)",
        ),
        (c_text, False, "  - .dynsym imports mmap, munmap WITH sysconf -> PT201 clean"),
        (c_text, False, "  - PT_LOAD p_align=16384 & PT_GNU_RELRO end=0x8000 -> PT202 clean"),
        (c_text, False, "  - ringbuf.cpp uses sysconf(_SC_PAGESIZE); CMake sets max-page-size=16384"),
        (c_green, True, "$ echo $?  -> 0"),
        (c_muted, False, ""),
        (c_cyan, True, "$ pagetrap scan examples/vendor-clean.aar --out ./existing-dir"),
        (c_amber, True, f"[UNABLE] E_OUTPUT_EXISTS: Refusing to write into existing output path (exit {existing_out_exit})"),
        (c_muted, False, ""),
        (c_cyan, False, "Synthetic offline fixtures | Pure Python 3.11+ stdlib | 0 deps | Exit 0 / 1 / 2"),
    ]

    # 12 frames totaling exactly 15,000 ms
    frame_specs: list[tuple[str, list[tuple[str, bool, str]], int, float]] = [
        ("1/2 Trap AAR (passes readelf!)", scene1_cmd, 700, 0.08),
        ("1/2 Trap AAR (passes readelf!)", scene1_cmd + scene1_body[:3], 1000, 0.18),
        ("1/2 Trap AAR (passes readelf!)", scene1_cmd + scene1_body[:5], 1200, 0.30),
        ("1/2 Trap AAR (passes readelf!)", scene1_cmd + scene1_body[:8], 1300, 0.42),
        ("1/2 Trap AAR (passes readelf!)", scene1_cmd + scene1_body, 2800, 0.56),
        ("2/2 Clean Pass + Safety Guard", scene2[:2], 900, 0.68),
        ("2/2 Clean Pass + Safety Guard", scene2[:5], 1100, 0.78),
        ("2/2 Clean Pass + Safety Guard", scene2[:6], 900, 0.84),
        ("2/2 Clean Pass + Safety Guard", scene2[:8], 1000, 0.90),
        ("2/2 Clean Pass + Safety Guard", scene2[:9], 1100, 0.94),
        ("2/2 Clean Pass + Safety Guard", scene2[:10], 1000, 0.97),
        ("2/2 Clean Pass + Safety Guard", scene2, 2000, 1.00),
    ]

    frames: list[Image.Image] = []
    durations: list[int] = []

    for stage_label, lines, duration_ms, progress in frame_specs:
        img = Image.new("RGB", (width, height), c_bg)
        draw = ImageDraw.Draw(img)

        draw.rounded_rectangle([(8, 8), (width - 9, height - 9)], radius=14, fill=c_bg, outline=c_border, width=2)
        draw.rounded_rectangle([(10, 10), (width - 11, 48)], radius=12, fill=c_chrome)
        draw.rectangle([(10, 34), (width - 11, 48)], fill=c_chrome)
        draw.line([(10, 48), (width - 11, 48)], fill=c_border, width=1)

        draw.ellipse([(26, 23), (38, 35)], fill="#ef4444")
        draw.ellipse([(46, 23), (58, 35)], fill="#f59e0b")
        draw.ellipse([(66, 23), (78, 35)], fill="#10b981")

        draw.text((96, 21), f"pagetrap v{__version__} — Android 16 KB Runtime Trap Scanner", fill=c_text, font=font_title)
        pill_w = 278
        draw.rounded_rectangle([(width - pill_w - 22, 17), (width - 22, 41)], radius=10, fill="#1e293b", outline="#334155")
        draw.text((width - pill_w - 10, 22), stage_label, fill=c_cyan, font=font_small)

        y = 66
        line_h = 28
        for color, is_bold, text in lines:
            fnt = font_bold if is_bold else font
            draw.text((28, y), text, fill=color, font=fnt)
            y += line_h

        bar_y = height - 28
        draw.rounded_rectangle([(28, bar_y), (width - 28, bar_y + 8)], radius=4, fill="#1e293b")
        fill_w = max(12, int((width - 56) * progress))
        bar_color = c_green if progress >= 0.72 else c_red
        draw.rounded_rectangle([(28, bar_y), (28 + fill_w, bar_y + 8)], radius=4, fill=bar_color)

        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=64))
        durations.append(duration_ms)

    gif_path.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(
        gif_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    write_assets = "--write-assets" in args

    trap_aar = Path("examples/vendor-16kb-trap.aar")
    trap_jni = Path("examples/jni")
    clean_aar = Path("examples/vendor-clean.aar")
    clean_jni = Path("examples/jni-clean")

    out_lines: list[str] = []

    def emit(line: str = "") -> None:
        out_lines.append(line)
        print(line)

    prev_cwd = Path.cwd()
    try:
        os.chdir(ROOT)
        emit("=== pagetrap offline Android 16 KB runtime trap scanner demo ===\n")

        # 1. Trap AAR (PASSES readelf PT_LOAD >= 16384!) + JNI source -> exit 1 + PT3xx reports
        with tempfile.TemporaryDirectory(prefix="pagetrap_demo_") as tmp:
            report_dir = Path(tmp) / "pagetrap-report"
            trap_rep = scan_target(trap_aar, src_dir=trap_jni)
            written = write_report_bundle(trap_rep, report_dir)

            assert trap_rep["exit_code"] == 1, f"Expected trap AAR fail, got {trap_rep}"
            assert trap_rep["stats"]["pt_load_aligned_elf64_count"] == 1, "Fixture must pass readelf PT_LOAD >= 16384"
            expected_rules = {"PT101", "PT102", "PT103", "PT201", "PT202", "PT203"}
            triggered = set(trap_rep["summary"]["counts_by_rule"].keys())
            assert expected_rules == triggered, f"Rule mismatch: missing={expected_rules - triggered}"

            emit(
                f"[1/3] scan examples/vendor-16kb-trap.aar --src examples/jni --out <new-dir> "
                f"({trap_rep['elapsed_ms']:.2f} ms)"
            )
            emit(
                f"      Result          : FAIL (exit {trap_rep['exit_code']}) | "
                f"elf64={trap_rep['stats']['elf64_count']} "
                f"(PT_LOAD 16K ok={trap_rep['stats']['pt_load_aligned_elf64_count']}) | "
                f"blocking={trap_rep['summary']['blocking_count']}/{trap_rep['summary']['finding_count']}"
            )
            emit(f"      Rule counts     : {json.dumps(trap_rep['summary']['counts_by_rule'])}")
            for finding in trap_rep["findings"]:
                emit(
                    f"      - {finding['rule_id']} [{finding['severity'].upper()}] ({finding['rule_name']}, "
                    f"conf={finding['confidence']}) @ {finding['location']}"
                )
            emit(
                f"      Reports written : {', '.join(Path(p).name for p in written.values())} "
                "(create-only, zero-script CSP HTML)\n"
            )

            # 3. Verify existing --out directory refuses with exit 2 (capture stderr cleanly)
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                existing_out_exit = cli_main(["scan", str(clean_aar), "--out", str(report_dir)])
            assert existing_out_exit == 2, f"Expected exit 2 for existing --out, got {existing_out_exit}"
            err_code = err_buf.getvalue().strip().split(":", 1)[0]

        # 2. Clean AAR + clean JNI -> exit 0, 0 findings
        clean_rep = scan_target(clean_aar, src_dir=clean_jni)
        assert clean_rep["exit_code"] == 0 and clean_rep["summary"]["finding_count"] == 0
        emit(f"[2/3] scan examples/vendor-clean.aar --src examples/jni-clean ({clean_rep['elapsed_ms']:.2f} ms)")
        emit(
            f"      Result          : PASS (exit {clean_rep['exit_code']}) | "
            f"elf64={clean_rep['stats']['elf64_count']} "
            f"(PT_LOAD 16K ok={clean_rep['stats']['pt_load_aligned_elf64_count']}) | findings=0\n"
        )

        emit("[3/3] scan examples/vendor-clean.aar --out <existing-dir>")
        emit(
            f"      Result          : UNABLE (exit {existing_out_exit}) | {err_code} — "
            "create-only guard refused existing directory"
        )

        total_ms = trap_rep["elapsed_ms"] + clean_rep["elapsed_ms"]
        emit(
            f"\nTotal offline scan time: {total_ms:.2f} ms "
            "(synthetic offline fixtures, zero network calls, zero objdump/NDK/Gradle deps)"
        )
    finally:
        os.chdir(prev_cwd)

    if write_assets:
        assets_dir = ROOT / "docs" / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        (assets_dir / "pagetrap-demo-transcript.txt").write_text(
            "\n".join(out_lines) + "\n", encoding="utf-8", newline="\n"
        )
        (assets_dir / "pagetrap-demo.svg").write_text(
            _build_svg(trap_rep, clean_rep), encoding="utf-8", newline="\n"
        )
        _write_demo_gif(assets_dir / "pagetrap-demo.gif", trap_rep, clean_rep, existing_out_exit)
        print(f"\n[ASSETS] Refreshed transcript, SVG, and GIF in {assets_dir.as_posix()}/")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
