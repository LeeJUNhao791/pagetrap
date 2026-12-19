"""Tests for pure-stdlib ELF64 parser and PT201/PT202/PT203 binary rules."""

from __future__ import annotations

import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import zipfile

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

from build_fixtures import EM_AARCH64, EM_X86_64, build_aar_bytes, build_synthetic_elf64
from pagetrap.elf64 import audit_elf_bytes
from pagetrap.errors import UnableError
from pagetrap.scanner import scan_target


class Elf64RulesTest(unittest.TestCase):
    def test_pt_load_passes_yet_pt201_catches_missing_page_query(self) -> None:
        so = build_synthetic_elf64(
            e_machine=EM_AARCH64,
            pt_load_align=16384,
            imported_syms=["mmap@LIBC", "mprotect@@LIBC"],
        )
        audit, findings = audit_elf_bytes(so, "lib/arm64-v8a/libtrap.so")
        self.assertTrue(audit.is_elf64)
        self.assertTrue(audit.pt_load_aligned_16k)
        self.assertEqual(audit.imported_mmap_apis, ["mmap", "mprotect"])
        self.assertEqual(audit.imported_page_query_apis, [])
        pt201 = [f for f in findings if f.rule_id == "PT201"]
        self.assertEqual(len(pt201), 1)
        self.assertEqual(pt201[0].severity, "high")
        self.assertEqual(pt201[0].confidence, "heuristic_high")
        self.assertIn("PASSES readelf PT_LOAD p_align >= 16384", pt201[0].message)

    def test_pt201_passes_with_sysconf_or_getpagesize_and_notes_getauxval(self) -> None:
        for query_sym in ("sysconf", "getpagesize"):
            so = build_synthetic_elf64(
                e_machine=EM_AARCH64,
                pt_load_align=16384,
                imported_syms=["mmap", query_sym],
            )
            audit, findings = audit_elf_bytes(so, "libok.so")
            self.assertEqual([f for f in findings if f.rule_id == "PT201"], [])
            self.assertEqual(audit.imported_page_query_apis, [query_sym])

        so_aux = build_synthetic_elf64(
            e_machine=EM_AARCH64,
            pt_load_align=16384,
            imported_syms=["mmap", "getauxval"],
        )
        audit_aux, findings_aux = audit_elf_bytes(so_aux, "libaux.so")
        self.assertTrue(audit_aux.imported_getauxval)
        pt201 = [f for f in findings_aux if f.rule_id == "PT201"]
        self.assertEqual(len(pt201), 1)
        self.assertIn("getauxval", pt201[0].message)

    def test_pt202_flags_misaligned_incongruent_pt_load_and_relro_overlap(self) -> None:
        so = build_synthetic_elf64(
            e_machine=EM_AARCH64,
            pt_load_align=4096,
            incongruent_vaddr=True,
            relro_end_offset=0x4200,
            rw_load_end_vaddr=0x6000,
        )
        audit, findings = audit_elf_bytes(so, "libbad.so")
        self.assertFalse(audit.pt_load_aligned_16k)
        self.assertTrue(audit.pt_load_incongruent)
        self.assertTrue(audit.relro_rw_overlap)
        pt202_names = {f.rule_name for f in findings if f.rule_id == "PT202"}
        self.assertEqual(pt202_names, {"pt-load-alignment", "relro-rw-page-overlap"})

    def test_pt203_allocator_signatures_and_aarch64_x86_64_immediates(self) -> None:
        for sym, expected in (("je_malloc", "jemalloc"), ("tc_malloc", "tcmalloc"), ("mi_malloc", "mimalloc")):
            so = build_synthetic_elf64(
                e_machine=EM_AARCH64,
                pt_load_align=16384,
                defined_syms=[sym],
            )
            audit, findings = audit_elf_bytes(so, f"{sym}.so")
            self.assertTrue(any(expected in item for item in audit.allocator_indicators))
            self.assertTrue(any(f.rule_id == "PT203" and f.rule_name == "allocator-signature" for f in findings))

        # AArch64 MOVZ #0x1000, MOVN #0xfff, ADD #0x1000 LSL #12
        arm_text = struct.pack("<4I", 0xD2820000, 0x9281FFE1, 0x91400400, 0xD65F03C0)
        so_arm = build_synthetic_elf64(e_machine=EM_AARCH64, pt_load_align=16384, text=arm_text)
        audit_arm, findings_arm = audit_elf_bytes(so_arm, "arm.so")
        self.assertEqual(audit_arm.text_immediate_hits, 3)
        imm_f = [f for f in findings_arm if f.rule_id == "PT203" and f.rule_name == "text-page-size-immediate"]
        self.assertEqual(len(imm_f), 1)
        self.assertIn("NOT full disassembly", imm_f[0].message)

        # x86_64 imm32 0x1000 and 0xfff and 0xfffff000
        x86_text = b"\x48\xc7\xc0\x00\x10\x00\x00\x25\xff\x0f\x00\x00\x25\x00\xf0\xff\xff\xc3"
        so_x86 = build_synthetic_elf64(e_machine=EM_X86_64, pt_load_align=16384, text=x86_text)
        audit_x86, findings_x86 = audit_elf_bytes(so_x86, "x86.so")
        self.assertEqual(audit_x86.text_immediate_hits, 3)
        self.assertTrue(any(f.rule_id == "PT203" and "EM_X86_64" in f.message for f in findings_x86))

    def test_pure_java_aar_and_elf32_report_no_64bit_native_libs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pure_aar = Path(tmp) / "pure-java.aar"
            with zipfile.ZipFile(pure_aar, "w") as zf:
                zf.writestr("AndroidManifest.xml", '<manifest package="com.example.pure" />')
                zf.writestr("classes.jar", b"PK\x05\x06" + b"\x00" * 18)

            rep = scan_target(pure_aar)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["scope_status"], "no_64bit_native_libs")
            self.assertEqual(rep["stats"]["elf64_count"], 0)

            elf32_so = Path(tmp) / "lib32.so"
            elf32_bytes = b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8 + struct.pack("<HH", 3, 40) + b"\x00" * 32
            elf32_so.write_bytes(elf32_bytes)
            rep32 = scan_target(elf32_so)
            self.assertEqual(rep32["exit_code"], 0)
            self.assertEqual(rep32["scope_status"], "no_64bit_native_libs")
            self.assertEqual(rep32["stats"]["elf32_count"], 1)

    def test_apk_and_aab_archive_scanning(self) -> None:
        trap_so = build_synthetic_elf64(e_machine=EM_AARCH64, pt_load_align=16384, imported_syms=["mmap"])
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "app.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("lib/arm64-v8a/libtrap.so", trap_so)
            rep_apk = scan_target(apk)
            self.assertEqual(rep_apk["exit_code"], 1)
            self.assertEqual(rep_apk["target_type"], "apk")
            self.assertIn("PT201", rep_apk["summary"]["counts_by_rule"])

            aab = Path(tmp) / "app.aab"
            with zipfile.ZipFile(aab, "w") as zf:
                zf.writestr("base/manifest/AndroidManifest.xml", b"manifest")
                zf.writestr("base/lib/arm64-v8a/libtrap.so", trap_so)
            rep_aab = scan_target(aab)
            self.assertEqual(rep_aab["exit_code"], 1)
            self.assertEqual(rep_aab["target_type"], "aab")
            self.assertIn("PT201", rep_aab["summary"]["counts_by_rule"])

    def test_corrupt_elf_and_non_applicable_inputs_exit_2(self) -> None:
        with self.assertRaises(UnableError):
            audit_elf_bytes(b"NOT_AN_ELF", "bad.so")
        with self.assertRaises(UnableError):
            audit_elf_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 10, "trunc.so")

        with tempfile.TemporaryDirectory() as tmp:
            empty_dir = Path(tmp) / "empty"
            empty_dir.mkdir()
            with self.assertRaises(UnableError) as ctx:
                scan_target(empty_dir)
            self.assertEqual(ctx.exception.code, "E_NON_APPLICABLE")

            random_aar = Path(tmp) / "not-android.aar"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("readme.txt", "hello")
            random_aar.write_bytes(buf.getvalue())
            with self.assertRaises(UnableError) as ctx2:
                scan_target(random_aar)
            self.assertEqual(ctx2.exception.code, "E_NON_APPLICABLE")

    def test_committed_synthetic_aar_matches_builder_deterministically(self) -> None:
        from build_fixtures import write_all_fixtures

        with tempfile.TemporaryDirectory() as tmp:
            regen = write_all_fixtures(Path(tmp))
            self.assertEqual(
                regen["trap_aar"].read_bytes(),
                (EXAMPLES_DIR / "vendor-16kb-trap.aar").read_bytes(),
            )
            self.assertEqual(
                regen["clean_aar"].read_bytes(),
                (EXAMPLES_DIR / "vendor-clean.aar").read_bytes(),
            )

    def test_build_aar_helper_smoke(self) -> None:
        so = build_synthetic_elf64(e_machine=EM_AARCH64, pt_load_align=16384, imported_syms=["mmap", "sysconf"])
        aar = build_aar_bytes("libok.so", so)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.aar"
            p.write_bytes(aar)
            rep = scan_target(p)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["scope_status"], "scanned")


if __name__ == "__main__":
    unittest.main()
