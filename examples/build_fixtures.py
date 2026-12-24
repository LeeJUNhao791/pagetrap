#!/usr/bin/env python3
"""Deterministic synthetic fixture generator for pagetrap.

Builds tiny, valid ELF64 .so libraries packaged inside Android .aar archives, plus
companion synthetic C++/CMake JNI sources:
  1. examples/vendor-16kb-trap.aar
     - PASSES readelf PT_LOAD p_align >= 16384 (all PT_LOAD p_align == 0x4000, congruent)
     - Triggers PT201 (imports mmap/mprotect/munmap without sysconf/getpagesize)
     - Triggers PT202 (PT_GNU_RELRO end 0x4200 overlaps writable PT_LOAD [0x4000, 0x6000))
     - Triggers PT203 (je_malloc symbol + jemalloc .rodata + AArch64 0x1000/0xfff .text immediates)
  2. examples/vendor-clean.aar
     - Valid ELF64 AArch64, PT_LOAD p_align == 0x4000, RELRO aligned at 0x8000
     - Imports mmap/munmap WITH sysconf, no allocator signatures, clean .text (NOP/RET)
  3. examples/jni/ringbuf.cpp + CMakeLists.txt (triggers PT101, PT102, PT103; comment does NOT false-positive)
  4. examples/jni-clean/ringbuf.cpp + CMakeLists.txt (passes cleanly with 0 findings)
"""

from __future__ import annotations

import io
from pathlib import Path
import struct
import zipfile

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

FIXED_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_DYN = 3
EM_AARCH64 = 183
EM_X86_64 = 62

PT_LOAD = 1
PT_GNU_RELRO = 0x6474E552
PF_R = 0x4
PF_W = 0x2
PF_X = 0x1

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_STRTAB = 3
SHT_DYNSYM = 11
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHN_UNDEF = 0
STB_GLOBAL = 1
STT_FUNC = 2


def build_synthetic_elf64(
    *,
    e_machine: int = EM_AARCH64,
    pt_load_align: int = 16384,
    relro_end_offset: int | None = None,
    imported_syms: list[str] | None = None,
    defined_syms: list[str] | None = None,
    rodata: bytes = b"",
    text: bytes = b"",
    incongruent_vaddr: bool = False,
    rw_load_end_vaddr: int = 0x6000,
) -> bytes:
    """Build a compact, structurally valid ELF64 shared object purely via stdlib struct."""
    imported_syms = imported_syms or []
    defined_syms = defined_syms or []

    # Build .dynstr
    dynstr_parts = [b"\x00"]
    sym_entries: list[tuple[int, int, int, int, int, int]] = [(0, 0, 0, 0, 0, 0)]
    cursor = 1

    for name in imported_syms:
        raw = name.encode("utf-8") + b"\x00"
        dynstr_parts.append(raw)
        sym_entries.append((cursor, (STB_GLOBAL << 4) | STT_FUNC, 0, SHN_UNDEF, 0, 0))
        cursor += len(raw)

    for name in defined_syms:
        raw = name.encode("utf-8") + b"\x00"
        dynstr_parts.append(raw)
        # st_shndx = 1 (.text section)
        sym_entries.append((cursor, (STB_GLOBAL << 4) | STT_FUNC, 0, 1, 0x100, 16))
        cursor += len(raw)

    dynstr = b"".join(dynstr_parts)
    dynsym = b"".join(struct.pack("<IBBHQQ", *entry) for entry in sym_entries)

    # Build .shstrtab
    sec_names = ["", ".text", ".rodata", ".dynsym", ".dynstr", ".shstrtab"]
    shstr_parts: list[bytes] = []
    name_offsets: dict[str, int] = {}
    s_cur = 0
    for sname in sec_names:
        name_offsets[sname] = s_cur
        raw = sname.encode("utf-8") + b"\x00"
        shstr_parts.append(raw)
        s_cur += len(raw)
    shstrtab = b"".join(shstr_parts)

    # Layout:
    # 0x000: ELF64 header (64 bytes)
    # 0x040: Program headers (2 or 3 * 56 bytes)
    # Sections start right after program headers
    ph_count = 3 if relro_end_offset is not None else 2
    ehdr_size = 64
    ph_size = 56
    sh_size = 64
    payload_start = ehdr_size + ph_count * ph_size

    text_off = payload_start
    text_bytes = text if text else b"\x1f\x20\x03\xd5\xc0\x03\x5f\xd6"  # NOP; RET
    rodata_off = text_off + len(text_bytes)
    rodata_bytes = rodata if rodata else b"\x00"
    # Align dynsym to 8 bytes
    dynsym_off = (rodata_off + len(rodata_bytes) + 7) & ~7
    pad_before_dynsym = dynsym_off - (rodata_off + len(rodata_bytes))
    dynstr_off = dynsym_off + len(dynsym)
    shstrtab_off = dynstr_off + len(dynstr)
    shoff = (shstrtab_off + len(shstrtab) + 7) & ~7
    pad_before_sh = shoff - (shstrtab_off + len(shstrtab))

    blob = bytearray()
    # Placeholder ELF header + Phdrs
    blob.extend(b"\x00" * payload_start)
    blob.extend(text_bytes)
    blob.extend(rodata_bytes)
    blob.extend(b"\x00" * pad_before_dynsym)
    blob.extend(dynsym)
    blob.extend(dynstr)
    blob.extend(shstrtab)
    blob.extend(b"\x00" * pad_before_sh)

    # Section headers (6 entries)
    shdrs = [
        # 0: SHT_NULL
        (0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        # 1: .text
        (name_offsets[".text"], SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0x1000, text_off, len(text_bytes), 0, 0, 4, 0),
        # 2: .rodata
        (name_offsets[".rodata"], SHT_PROGBITS, SHF_ALLOC, 0x2000, rodata_off, len(rodata_bytes), 0, 0, 1, 0),
        # 3: .dynsym (sh_link=4 -> .dynstr)
        (name_offsets[".dynsym"], SHT_DYNSYM, SHF_ALLOC, 0x3000, dynsym_off, len(dynsym), 4, 1, 8, 24),
        # 4: .dynstr
        (name_offsets[".dynstr"], SHT_STRTAB, SHF_ALLOC, 0x3500, dynstr_off, len(dynstr), 0, 0, 1, 0),
        # 5: .shstrtab
        (name_offsets[".shstrtab"], SHT_STRTAB, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0),
    ]
    for sh in shdrs:
        blob.extend(struct.pack("<IIQQQQIIQQ", *sh))

    total_size = len(blob)

    # Program headers:
    # PT_LOAD[0] RX segment congruent mod 16384 (vaddr=0, offset=0) unless incongruent_vaddr=True
    load0_vaddr = 0x1000 if incongruent_vaddr else 0x0
    phdrs = [
        (PT_LOAD, PF_R | PF_X, 0, load0_vaddr, load0_vaddr, total_size, total_size, pt_load_align),
        # PT_LOAD[1] RW segment starting at 0x4000, offset 0x0 (both 0 mod 16384!)
        (PT_LOAD, PF_R | PF_W, 0, 0x4000, 0x4000, min(total_size, 0x2000), rw_load_end_vaddr - 0x4000, pt_load_align),
    ]
    if relro_end_offset is not None:
        relro_start = 0x4000
        relro_memsz = relro_end_offset - relro_start
        phdrs.append((PT_GNU_RELRO, PF_R, 0, relro_start, relro_start, relro_memsz, relro_memsz, 1))

    ph_bytes = b"".join(struct.pack("<IIQQQQQQ", *ph) for ph in phdrs)
    blob[ehdr_size : ehdr_size + len(ph_bytes)] = ph_bytes

    # ELF64 header
    e_ident = b"\x7fELF" + bytes([ELFCLASS64, ELFDATA2LSB, 1, 0]) + b"\x00" * 8
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        ET_DYN,
        e_machine,
        1,  # EV_CURRENT
        0x1000,  # e_entry
        ehdr_size,  # e_phoff
        shoff,  # e_shoff
        0,  # e_flags
        ehdr_size,  # e_ehsize
        ph_size,  # e_phentsize
        len(phdrs),  # e_phnum
        sh_size,  # e_shentsize
        len(shdrs),  # e_shnum
        5,  # e_shstrndx -> .shstrtab
    )
    blob[:ehdr_size] = ehdr
    return bytes(blob)


def _empty_jar_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=FIXED_ZIP_TIME)
        info.create_system = 3
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o100644 << 16
        zf.writestr(info, b"Manifest-Version: 1.0\n")
    return buf.getvalue()


def build_aar_bytes(so_name: str, so_bytes: bytes, *, abi: str = "arm64-v8a", package: str = "com.example.vendor") -> bytes:
    """Create a deterministic synthetic Android .aar archive."""
    manifest = (
        f'<?xml version="1.0" encoding="utf-8"?>\n'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}" />\n'
    ).encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, payload in sorted(
            [
                ("AndroidManifest.xml", manifest),
                ("classes.jar", _empty_jar_bytes()),
                (f"jni/{abi}/{so_name}", so_bytes),
            ],
            key=lambda item: item[0],
        ):
            info = zipfile.ZipInfo(arcname, date_time=FIXED_ZIP_TIME)
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            zf.writestr(info, payload)
    return buf.getvalue()


TRAP_CPP = """\
// Legacy design doc mentions PAGE_SIZE 4096 (comment must NOT trigger PT101).
/* Old hardware assumed 0x1000 bytes per page; keep this note only in comments. */
#include <cstddef>
#include <sys/mman.h>

#define VENDOR_PAGE_SIZE 4096

void* allocate_ring(std::size_t requested_bytes) {
    const std::size_t aligned = (requested_bytes + 4095) & ~4095;
    const std::size_t page_count = aligned >> 12;
    (void)page_count;
    return mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
"""

TRAP_CMAKE = """\
cmake_minimum_required(VERSION 3.22.1)
project(vendortrap)

add_library(vendortrap SHARED ringbuf.cpp)
"""

CLEAN_CPP = """\
// Previously hardcoded PAGE_SIZE 4096 — migrated to sysconf(_SC_PAGESIZE).
#include <cstddef>
#include <sys/mman.h>
#include <unistd.h>

static std::size_t runtime_page_size() {
    static const std::size_t kPageSize = static_cast<std::size_t>(sysconf(_SC_PAGESIZE));
    return kPageSize > 0 ? kPageSize : 16384;
}

void* allocate_ring(std::size_t requested_bytes) {
    const std::size_t ps = runtime_page_size();
    const std::size_t aligned = (requested_bytes + ps - 1) & ~(ps - 1);
    return mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}
"""

CLEAN_CMAKE = """\
cmake_minimum_required(VERSION 3.22.1)
project(vendorclean)

add_library(vendorclean SHARED ringbuf.cpp)
target_link_options(vendorclean PRIVATE "LINKER:-z,max-page-size=16384")
# Enabled via Gradle: -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON
"""


def write_all_fixtures(out_dir: Path = EXAMPLES) -> dict[str, Path]:
    """Generate and write all deterministic synthetic fixtures under out_dir."""
    trap_text = struct.pack(
        "<4I",
        0xD2820000,  # MOVZ X0, #0x1000
        0x9281FFE1,  # MOVN X1, #0x0fff (~0xfff)
        0x91400400,  # ADD  X0, X0, #1, LSL #12
        0xD65F03C0,  # RET
    )
    trap_so = build_synthetic_elf64(
        e_machine=EM_AARCH64,
        pt_load_align=16384,  # PASSES readelf PT_LOAD >= 16384!
        relro_end_offset=0x4200,  # Overlaps writable PT_LOAD [0x4000, 0x6000) -> PT202
        imported_syms=["mmap", "mprotect", "munmap"],  # Missing sysconf/getpagesize -> PT201
        defined_syms=["je_malloc"],  # Allocator signature -> PT203
        rodata=b"synthetic jemalloc 5.2 runtime\x00",
        text=trap_text,  # Raw AArch64 0x1000/0xfff immediates -> PT203
    )
    clean_text = struct.pack("<2I", 0xD503201F, 0xD65F03C0)  # NOP; RET
    clean_so = build_synthetic_elf64(
        e_machine=EM_AARCH64,
        pt_load_align=16384,
        relro_end_offset=0x8000,  # Clean 16 KB boundary
        rw_load_end_vaddr=0x8000,
        imported_syms=["mmap", "munmap", "sysconf"],  # Imports sysconf -> PT201 clean
        defined_syms=["vendor_clean_init"],
        rodata=b"synthetic clean runtime\x00",
        text=clean_text,
    )

    trap_aar_path = out_dir / "vendor-16kb-trap.aar"
    clean_aar_path = out_dir / "vendor-clean.aar"
    jni_dir = out_dir / "jni"
    jni_clean_dir = out_dir / "jni-clean"
    jni_dir.mkdir(parents=True, exist_ok=True)
    jni_clean_dir.mkdir(parents=True, exist_ok=True)

    trap_aar_path.write_bytes(build_aar_bytes("libvendortrap.so", trap_so, package="com.example.vendortrap"))
    clean_aar_path.write_bytes(build_aar_bytes("libvendorclean.so", clean_so, package="com.example.vendorclean"))

    trap_cpp_path = jni_dir / "ringbuf.cpp"
    trap_cmake_path = jni_dir / "CMakeLists.txt"
    clean_cpp_path = jni_clean_dir / "ringbuf.cpp"
    clean_cmake_path = jni_clean_dir / "CMakeLists.txt"

    trap_cpp_path.write_text(TRAP_CPP, encoding="utf-8", newline="\n")
    trap_cmake_path.write_text(TRAP_CMAKE, encoding="utf-8", newline="\n")
    clean_cpp_path.write_text(CLEAN_CPP, encoding="utf-8", newline="\n")
    clean_cmake_path.write_text(CLEAN_CMAKE, encoding="utf-8", newline="\n")

    return {
        "trap_aar": trap_aar_path,
        "clean_aar": clean_aar_path,
        "trap_cpp": trap_cpp_path,
        "trap_cmake": trap_cmake_path,
        "clean_cpp": clean_cpp_path,
        "clean_cmake": clean_cmake_path,
    }


def main() -> int:
    written = write_all_fixtures()
    for key, path in written.items():
        print(f"wrote {key}: {path.relative_to(ROOT).as_posix()} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
