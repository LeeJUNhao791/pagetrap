"""Tests for PT101/PT102/PT103 source & build configuration rules and safe comment stripping."""

from __future__ import annotations

from pathlib import Path
import unittest

from pagetrap.source_scanner import (
    scan_build_files,
    scan_source_text,
    strip_c_like_comments_and_strings,
)


class SourceRulesTest(unittest.TestCase):
    def test_comment_and_string_stripping_avoids_false_positives_and_preserves_lines(self) -> None:
        src = """\
// #define PAGE_SIZE 4096
/* mmap(nullptr, 4096, PROT_READ, MAP_PRIVATE, -1, 0);
   size_t aligned = (page_len + 4095) & ~4095; */
const char* msg = "PAGE_SIZE=4096 mmap(0, 0x1000)";
const char* raw = R"TAG(
#define PAGE_SIZE 4096
)TAG";
int real_line = 1;
"""
        findings = scan_source_text(src, "src/safe.cpp")
        self.assertEqual(findings, [], f"Expected zero false positives, got {findings}")
        cleaned = strip_c_like_comments_and_strings(src)
        self.assertEqual(len(cleaned.splitlines()), len(src.splitlines()))

    def test_pt101_macro_and_direct_memory_api_multiline(self) -> None:
        src = """\
#define CUSTOM_PAGE_SIZE 4096
#define PAGE_SHIFT 12
void f(size_t n) {
    void* p = mmap(
        nullptr,
        0x1000UL,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0
    );
    (void)p;
}
"""
        findings = scan_source_text(src, "jni/mem.cpp")
        pt101 = [f for f in findings if f.rule_id == "PT101"]
        self.assertEqual(len(pt101), 3)
        self.assertEqual(sorted(f.line for f in pt101), [1, 2, 6])
        self.assertTrue(all(f.severity == "high" for f in pt101))
        # Missing sysconf/getpagesize also emits PT102
        pt102_missing = [f for f in findings if f.rule_id == "PT102" and f.rule_name == "missing-runtime-page-query"]
        self.assertEqual(len(pt102_missing), 1)
        self.assertEqual(pt102_missing[0].severity, "medium")

    def test_pt101_rust_constants_and_lifetimes(self) -> None:
        src = """\
// const PAGE_SIZE: usize = 4096;
pub const PAGE_SIZE: usize = 0x1000;
const RAW: &str = r#"#define PAGE_SIZE 4096"#;
fn borrow<'a>(buf: &'a [u8]) -> usize {
    let aligned_buf = (buf.len() + 0xfff) & !0xfff;
    let pages = aligned_buf >> 12;
    pages
}
"""
        findings = scan_source_text(src, "src/lib.rs", is_rust=True)
        pt101 = [f for f in findings if f.rule_id == "PT101"]
        self.assertEqual(len(pt101), 1)
        self.assertEqual(pt101[0].line, 2)
        pt102 = [f for f in findings if f.rule_id == "PT102" and f.rule_name == "manual-page-bit-arithmetic"]
        self.assertEqual(len(pt102), 1)
        self.assertEqual(pt102[0].line, 6)

    def test_pt102_ignores_unrelated_bitshift_and_downgrades_when_sysconf_present(self) -> None:
        unrelated = """\
uint32_t rgb_hash(uint32_t color) {
    uint32_t hue = (color >> 12) & 0xfff;
    return hue;
}
"""
        self.assertEqual(scan_source_text(unrelated, "jni/color.cpp"), [])

        with_sysconf = """\
long ps = sysconf(_SC_PAGESIZE);
size_t page_count = buf_len >> 12;
size_t rem = buf_len & 0xfff;
size_t div_pages = buf_len / 4096;
"""
        findings = scan_source_text(with_sysconf, "jni/mixed.cpp")
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.rule_id == "PT102" and f.severity == "medium" for f in findings))

    def test_pt101_ignores_my_mmap_and_clean_sysconf_source(self) -> None:
        src = """\
#include <unistd.h>
void* my_mmap(int dummy);
void f(size_t n) {
    const size_t ps = (size_t)sysconf(_SC_PAGESIZE);
    size_t aligned = (n + ps - 1) & ~(ps - 1);
    (void)my_mmap(4096);
    mmap(nullptr, aligned, PROT_READ, MAP_PRIVATE, -1, 0);
}
"""
        self.assertEqual(scan_source_text(src, "jni/clean.cpp"), [])

    def test_pt103_cmake_gradle_ndk_and_application_mk(self) -> None:
        bad_builds = [
            (Path("CMakeLists.txt"), "add_library(foo SHARED foo.cpp)\n"),
            (Path("Application.mk"), "APP_ABI := arm64-v8a\nAPP_SUPPORT_FLEXIBLE_PAGE_SIZES := false\n"),
            (
                Path("build.gradle.kts"),
                """\
android {
    ndkVersion = "26.3.11579264"
    externalNativeBuild { cmake { path = file("CMakeLists.txt") } }
    // arguments += "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON" (commented out!)
    defaultConfig { externalNativeBuild { cmake { arguments += "-Wl,-z,max-page-size=4096" } } }
}
""",
            ),
            (Path("libs.versions.toml"), '[versions]\nndk = "25.2.9519653"\n'),
            (Path("gradle.properties"), "android.ndkVersion=26.1.10909125\n"),
        ]
        findings = scan_build_files(bad_builds)
        names = {f.rule_name for f in findings}
        self.assertTrue(all(f.rule_id == "PT103" and f.severity == "medium" for f in findings))
        self.assertIn("flexible-page-size-disabled", names)
        self.assertIn("max-page-size-under-16k", names)
        self.assertIn("ndk-version-below-27", names)
        self.assertIn("cmake-missing-16k-flag", names)
        self.assertIn("ndk-build-missing-16k-flag", names)
        self.assertIn("gradle-missing-16k-flag", names)

    def test_pt103_clean_project_level_flag_suppresses_cmake_warning(self) -> None:
        good_builds = [
            (Path("CMakeLists.txt"), "add_library(foo SHARED foo.cpp)\n"),
            (
                Path("build.gradle.kts"),
                """\
android {
    ndkVersion = "28.0.12674087"
    externalNativeBuild {
        cmake {
            arguments += "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON"
        }
    }
}
""",
            ),
        ]
        self.assertEqual(scan_build_files(good_builds), [])


if __name__ == "__main__":
    unittest.main()
