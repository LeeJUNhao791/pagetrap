"""Tests for CLI three-state exit contract, safety guards, PT3xx reports, CSP HTML, and redaction."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import zipfile

from pagetrap import __version__
from pagetrap.cli import main as cli_main
from pagetrap.errors import UnableError
from pagetrap.reporter import CSP_POLICY, render_report_html, write_report_bundle
from pagetrap.safety import redact_text
from pagetrap.scanner import scan_target

ROOT = Path(__file__).resolve().parent.parent
TRAP_AAR = ROOT / "examples" / "vendor-16kb-trap.aar"
TRAP_JNI = ROOT / "examples" / "jni"
CLEAN_AAR = ROOT / "examples" / "vendor-clean.aar"
CLEAN_JNI = ROOT / "examples" / "jni-clean"


class CliSafetyAndReportsTest(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            code = cli_main(argv)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_version_and_invalid_args(self) -> None:
        code, out, _ = self._run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"pagetrap {__version__}")

        code_bad, _, _ = self._run_cli(["unknown-cmd"])
        self.assertEqual(code_bad, 2)

        code_miss, _, err = self._run_cli(["scan", str(ROOT / "does-not-exist.aar")])
        self.assertEqual(code_miss, 2)
        self.assertIn("E_FILE_NOT_FOUND", err)

        with tempfile.TemporaryDirectory() as tmp:
            txt = Path(tmp) / "notes.txt"
            txt.write_text("hi", encoding="utf-8")
            code_ext, _, err_ext = self._run_cli(["scan", str(txt)])
            self.assertEqual(code_ext, 2)
            self.assertIn("E_UNSUPPORTED_TARGET", err_ext)

    def test_exit_0_clean_exit_1_trap_and_fail_on_thresholds(self) -> None:
        code_clean, out_clean, _ = self._run_cli(
            ["scan", str(CLEAN_AAR), "--src", str(CLEAN_JNI), "--format", "json"]
        )
        self.assertEqual(code_clean, 0)
        rep_clean = json.loads(out_clean)
        self.assertEqual(rep_clean["status"], "pass")
        self.assertEqual(rep_clean["summary"]["finding_count"], 0)

        code_trap, out_trap, _ = self._run_cli(
            ["scan", str(TRAP_AAR), "--src", str(TRAP_JNI), "--format", "json"]
        )
        self.assertEqual(code_trap, 1)
        rep_trap = json.loads(out_trap)
        self.assertEqual(
            set(rep_trap["summary"]["counts_by_rule"].keys()),
            {"PT101", "PT102", "PT103", "PT201", "PT202", "PT203"},
        )

        # Directory with only PT103 (medium): passes with --fail-on high, fails with --fail-on medium
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "cmake_only"
            d.mkdir()
            (d / "CMakeLists.txt").write_text("add_library(demo SHARED demo.cpp)\n", encoding="utf-8")
            code_hi, _, _ = self._run_cli(["scan", str(d), "--fail-on", "high"])
            code_med, _, _ = self._run_cli(["scan", str(d), "--fail-on", "medium"])
            self.assertEqual(code_hi, 0)
            self.assertEqual(code_med, 1)

    def test_oversized_and_max_entries_exit_2(self) -> None:
        code, _, err = self._run_cli(["scan", str(TRAP_AAR), "--max-file-bytes", "64"])
        self.assertEqual(code, 2)
        self.assertIn("E_FILE_TOO_LARGE", err)

        code_ent, _, err_ent = self._run_cli(["scan", str(TRAP_AAR), "--max-entries", "1"])
        self.assertEqual(code_ent, 2)
        self.assertIn("E_TOO_MANY_ENTRIES", err_ent)

    def test_path_traversal_and_symlink_reparse_rejection(self) -> None:
        code, _, err = self._run_cli(["scan", "../escape.aar"])
        self.assertEqual(code, 2)
        self.assertIn("E_PATH_TRAVERSAL", err)

        code_out, _, err_out = self._run_cli(["scan", str(CLEAN_AAR), "--out", "sub/../escape"])
        self.assertEqual(code_out, 2)
        self.assertIn("E_PATH_TRAVERSAL", err_out)

        # Simulate Windows FILE_ATTRIBUTE_REPARSE_POINT deterministically across platforms
        fake_stat = mock.MagicMock()
        fake_stat.st_mode = stat.S_IFREG | 0o644
        fake_stat.st_file_attributes = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT
        with mock.patch("pagetrap.safety.os.lstat", return_value=fake_stat):
            with self.assertRaises(UnableError) as ctx:
                scan_target(CLEAN_AAR)
            self.assertEqual(ctx.exception.code, "E_SYMLINK_REJECTED")

    def test_zip_slip_duplicate_symlink_encrypted_and_zip_bomb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Zip-slip
            z_slip = Path(tmp) / "slip.aar"
            with zipfile.ZipFile(z_slip, "w") as zf:
                zf.writestr("../evil.so", b"x")
            with self.assertRaises(UnableError) as ctx:
                scan_target(z_slip)
            self.assertEqual(ctx.exception.code, "E_ZIP_SLIP")

            # Duplicate member name
            z_dup = Path(tmp) / "dup.aar"
            with zipfile.ZipFile(z_dup, "w") as zf:
                zf.writestr("jni/arm64-v8a/liba.so", b"a")
                zf.writestr("jni/arm64-v8a/LIBA.so", b"b")
            with self.assertRaises(UnableError) as ctx_dup:
                scan_target(z_dup)
            self.assertEqual(ctx_dup.exception.code, "E_ZIP_DUPLICATE_MEMBER")

            # Symlink entry inside ZIP
            z_sym = Path(tmp) / "sym.aar"
            with zipfile.ZipFile(z_sym, "w") as zf:
                info = zipfile.ZipInfo("jni/arm64-v8a/link.so")
                info.external_attr = 0o120777 << 16
                zf.writestr(info, b"/etc/passwd")
            with self.assertRaises(UnableError) as ctx_sym:
                scan_target(z_sym)
            self.assertEqual(ctx_sym.exception.code, "E_SYMLINK_REJECTED")

            # Encrypted flag (patch general-purpose bit flag 0x1 in central directory & local header)
            z_enc = Path(tmp) / "enc.aar"
            raw_zip = bytearray()
            buf_enc = io.BytesIO()
            with zipfile.ZipFile(buf_enc, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("jni/arm64-v8a/enc.so", b"secret")
            raw_zip.extend(buf_enc.getvalue())
            # Flip bit 0 in local header (PK\x03\x04 + 2 bytes version + 2 bytes flags)
            lh = raw_zip.find(b"PK\x03\x04")
            raw_zip[lh + 6] |= 0x01
            # Flip bit 0 in central directory header (PK\x01\x02 + 4 bytes versions + 2 bytes flags)
            cd = raw_zip.find(b"PK\x01\x02")
            raw_zip[cd + 8] |= 0x01
            z_enc.write_bytes(bytes(raw_zip))
            with self.assertRaises(UnableError) as ctx_enc:
                scan_target(z_enc)
            self.assertEqual(ctx_enc.exception.code, "E_ZIP_ENCRYPTED")

            # Zip bomb: highly compressible 2 MiB zeros -> tiny compressed entry (>20x and >512 KiB)
            z_bomb = Path(tmp) / "bomb.aar"
            with zipfile.ZipFile(z_bomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("jni/arm64-v8a/bomb.so", b"\x00" * (2 * 1024 * 1024))
            with self.assertRaises(UnableError) as ctx_bomb:
                scan_target(z_bomb)
            self.assertEqual(ctx_bomb.exception.code, "E_ZIP_BOMB")

    def test_create_only_out_refuses_existing_even_empty_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            existing_empty = Path(tmp) / "empty-out"
            existing_empty.mkdir()
            code, _, err = self._run_cli(["scan", str(CLEAN_AAR), "--out", str(existing_empty)])
            self.assertEqual(code, 2)
            self.assertIn("E_OUTPUT_EXISTS", err)

            new_out = Path(tmp) / "fresh-out"
            code2, _, _ = self._run_cli(
                ["scan", str(TRAP_AAR), "--src", str(TRAP_JNI), "--out", str(new_out)]
            )
            self.assertEqual(code2, 1)
            for fname in ("report.json", "report.md", "report.html"):
                self.assertTrue((new_out / fname).is_file(), f"Missing {fname}")

            j = json.loads((new_out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(j["input_fingerprints"][0]["sha256"]), 64)
            md = (new_out / "report.md").read_text(encoding="utf-8")
            self.assertIn("sysconf(_SC_PAGESIZE)", md)
            self.assertIn("adb shell getconf PAGE_SIZE", md)
            html_doc = (new_out / "report.html").read_text(encoding="utf-8")
            self.assertIn(CSP_POLICY, html_doc)
            self.assertNotIn("<script", html_doc.lower())

    def test_redaction_and_csp_html_escaping(self) -> None:
        # Synthetic placeholder strings only
        samples = [
            r"C:\Users\alice\proj\lib.so",
            "D:/Users/bob/proj/lib.so",
            "/Users/carol/proj/lib.so",
            "/home/dave/proj/lib.so",
        ]
        for s in samples:
            self.assertIn("<USER_HOME>", redact_text(s))

        secrets = [
            "sk-exampleToken123456",
            "ghp_exampleToken123456",
            "github_pat_example123456",
            "AKIAEXAMPLE123456",
            "AIzaExampleKey12345",
            "xoxb-123456-abcdef",
        ]
        for sec in secrets:
            self.assertEqual(redact_text(sec), "<REDACTED_SECRET>")

        report = scan_target(CLEAN_AAR)
        report["target"] = r"C:\Users\alice\<script>alert(1)</script> ghp_secretToken12345"
        report["findings"].append(
            {
                "rule_id": "PT101",
                "rule_name": "xss-check",
                "family": "PT1xx",
                "severity": "high",
                "confidence": "high",
                "blocking": True,
                "location": "/home/dave/<b>bad</b>.cpp:1",
                "line": 1,
                "message": "<img src=x onerror=alert(1)> sk-fakeSecretKey999",
                "detail": "D:/Users/bob/detail",
                "snippet": "AKIAFAKEKEY12345",
                "remediation": "AIzaFakeKey12345 xoxb-999999-test",
            }
        )
        rendered = render_report_html(report)
        self.assertIn(CSP_POLICY, rendered)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("<img src=x onerror=alert(1)>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        for leaked in ("alice", "bob", "dave", "ghp_secretToken", "sk-fakeSecretKey", "AKIAFAKEKEY", "AIzaFakeKey", "xoxb-999999"):
            self.assertNotIn(leaked, rendered)

        # Also verify bundle redaction on disk
        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "redacted-out"
            write_report_bundle(report, bundle_dir)
            for fname in ("report.json", "report.md", "report.html"):
                content = (bundle_dir / fname).read_text(encoding="utf-8")
                if fname.endswith(".html"):
                    self.assertIn("&lt;USER_HOME&gt;", content)
                    self.assertIn("&lt;REDACTED_SECRET&gt;", content)
                else:
                    self.assertIn("<USER_HOME>", content)
                    self.assertIn("<REDACTED_SECRET>", content)
                self.assertNotIn("ghp_secretToken", content)


if __name__ == "__main__":
    unittest.main()
