"""Pure-stdlib ELF64 parser and PT201/PT202/PT203 Android 16 KB binary deep checks."""

from __future__ import annotations

import re
import struct

from pagetrap.errors import UnableError
from pagetrap.models import ElfAuditResult, Finding, PAGE_MASK_16K, PAGE_SIZE_16K
from pagetrap.safety import sha256_bytes

ELF_MAGIC = b"\x7fELF"
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

PT_LOAD = 1
PT_GNU_RELRO = 0x6474E552
PF_W = 0x2

SHT_SYMTAB = 2
SHT_DYNSYM = 11
SHN_UNDEF = 0

EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

MACHINE_NAMES: dict[int, str] = {
    3: "EM_386",
    40: "EM_ARM",
    62: "EM_X86_64",
    183: "EM_AARCH64",
    243: "EM_RISCV",
}

MAX_HEADER_COUNT = 65535
MAX_SCAN_SECTION_BYTES = 4 * 1024 * 1024  # Bound .rodata/.text scans to 4 MiB per section
MAX_IMMEDIATE_SAMPLES = 8

MEMORY_MAPPING_APIS: frozenset[str] = frozenset(
    {
        "mmap",
        "mmap64",
        "mprotect",
        "munmap",
        "madvise",
        "posix_memalign",
        "aligned_alloc",
    }
)

PAGE_QUERY_APIS: frozenset[str] = frozenset(
    {
        "getpagesize",
        "sysconf",
    }
)

_ALLOCATOR_SYMBOL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("jemalloc", re.compile(r"^(?:je_(?:malloc|calloc|realloc|free|mallctl|mallocx|rallocx)|jemalloc)\b")),
    ("tcmalloc", re.compile(r"^(?:tc_(?:malloc|calloc|realloc|free|memalign|new)|tcmalloc)\b")),
    ("mimalloc", re.compile(r"^(?:mi_(?:malloc|calloc|realloc|free|heap_|arena_)|mimalloc)\b")),
    ("rpmalloc", re.compile(r"^(?:rpmalloc|rpfree|rpaligned_alloc)\b")),
    ("dlmalloc", re.compile(r"^(?:dlmalloc|dlfree|dlcalloc|dlmemalign)\b")),
    ("scudo", re.compile(r"^scudo_")),
)

_ALLOCATOR_RODATA_RULES: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("jemalloc", re.compile(rb"(?i)\bjemalloc(?:\s+v?\d|\b|[-_])")),
    ("tcmalloc", re.compile(rb"(?i)\btcmalloc(?:\s+v?\d|\b|[-_])")),
    ("mimalloc", re.compile(rb"(?i)\bmimalloc(?:\s+v?\d|\b|[-_])")),
    ("rpmalloc", re.compile(rb"(?i)\brpmalloc\b")),
    ("dlmalloc", re.compile(rb"(?i)\bdlmalloc\b")),
    ("scudo", re.compile(rb"(?i)\bscudo(?:_standalone|\s+allocator)\b")),
)


def _read_cstr(table: bytes, offset: int, max_len: int = 512) -> str:
    """Safely extract a NUL-terminated UTF-8/ASCII string from a string table."""
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\x00", offset, min(len(table), offset + max_len))
    if end == -1:
        end = min(len(table), offset + max_len)
    return table[offset:end].decode("utf-8", errors="replace")


def _strip_sym_version(name: str) -> str:
    """Normalize versioned ELF symbol names such as `mmap@LIBC` -> `mmap`."""
    idx = name.find("@")
    return name[:idx] if idx != -1 else name


def _scan_aarch64_immediates(text_bytes: bytes, base_addr: int) -> tuple[int, list[str]]:
    """Heuristic scan of AArch64 32-bit instructions for 0x1000/0xfff page-size immediates."""
    hits = 0
    samples: list[str] = []
    limit = len(text_bytes) - (len(text_bytes) % 4)
    for off in range(0, limit, 4):
        (insn,) = struct.unpack_from("<I", text_bytes, off)
        kind: str | None = None
        if (insn & 0x7FE00000) == 0x52800000:
            imm16 = (insn >> 5) & 0xFFFF
            if imm16 == 0x1000:
                kind = "MOVZ #0x1000"
            elif imm16 == 0x0FFF:
                kind = "MOVZ #0xfff"
        elif (insn & 0x7FE00000) == 0x12800000:
            imm16 = (insn >> 5) & 0xFFFF
            if imm16 == 0x0FFF:
                kind = "MOVN #0xfff (~0xfff)"
        elif (insn & 0x1FC00000) == 0x11400000 and ((insn >> 10) & 0xFFF) == 0x001:
            kind = "ADD/SUB #0x1000 (LSL #12)"

        if kind is not None:
            hits += 1
            if len(samples) < MAX_IMMEDIATE_SAMPLES:
                samples.append(f"0x{base_addr + off:x}: {kind} (0x{insn:08x})")
    return hits, samples


def _scan_x86_64_immediates(text_bytes: bytes, base_addr: int) -> tuple[int, list[str]]:
    """Raw byte-pattern heuristic scan of x86_64 .text for 4-byte LE 0x1000 / 0xfff / ~0xfff immediates."""
    hits = 0
    samples: list[str] = []
    patterns = (
        (b"\x00\x10\x00\x00", "imm32 0x1000"),
        (b"\xff\x0f\x00\x00", "imm32 0x0fff"),
        (b"\x00\xf0\xff\xff", "imm32 0xfffff000 (~0xfff)"),
    )
    for pat, label in patterns:
        start = 0
        while True:
            idx = text_bytes.find(pat, start)
            if idx == -1:
                break
            hits += 1
            if len(samples) < MAX_IMMEDIATE_SAMPLES:
                samples.append(f"0x{base_addr + idx:x}: {label}")
            start = idx + 4
    return hits, samples


def _infer_abi_from_path(entry_path: str) -> str:
    parts = entry_path.replace("\\", "/").split("/")
    known_abis = {"arm64-v8a", "x86_64", "armeabi-v7a", "x86", "riscv64"}
    for part in parts:
        if part in known_abis:
            return part
        if part.startswith("android.") and part[8:] in known_abis:
            return part[8:]
    return "unknown"


def audit_elf_bytes(
    data: bytes,
    entry_path: str,
    *,
    abi: str | None = None,
) -> tuple[ElfAuditResult, list[Finding]]:
    """Parse ELF header/sections and execute PT201/PT202/PT203 checks without external tools."""
    resolved_abi = abi or _infer_abi_from_path(entry_path)
    digest = sha256_bytes(data)

    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise UnableError("E_INVALID_ELF", f"Not a valid ELF binary (bad magic or truncated header): {entry_path}")

    ei_class = data[4]
    ei_data = data[5]
    if ei_data not in (ELFDATA2LSB, ELFDATA2MSB):
        raise UnableError("E_INVALID_ELF", f"Unsupported ELF endianness ({ei_data}): {entry_path}")
    endian = "<" if ei_data == ELFDATA2LSB else ">"

    if ei_class == ELFCLASS32:
        if len(data) < 52:
            raise UnableError("E_INVALID_ELF", f"Truncated ELF32 header: {entry_path}")
        (_e_type, e_machine) = struct.unpack_from(endian + "HH", data, 16)
        return (
            ElfAuditResult(
                entry_path=entry_path,
                abi=resolved_abi,
                ei_class=32,
                e_machine=e_machine,
                machine_name=MACHINE_NAMES.get(e_machine, f"EM_{e_machine}"),
                size_bytes=len(data),
                sha256=digest,
                is_elf64=False,
            ),
            [],
        )

    if ei_class != ELFCLASS64:
        raise UnableError("E_INVALID_ELF", f"Unsupported ELF class ({ei_class}): {entry_path}")

    if len(data) < 64:
        raise UnableError("E_INVALID_ELF", f"Truncated ELF64 header: {entry_path}")

    (
        _e_type,
        e_machine,
        _e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)

    if e_phnum > MAX_HEADER_COUNT or e_shnum > MAX_HEADER_COUNT:
        raise UnableError("E_INVALID_ELF", f"Unbounded ELF64 header table count: {entry_path}")

    # Parse program headers
    pt_loads: list[tuple[int, int, int, int, int, int]] = []  # (flags, offset, vaddr, filesz, memsz, align)
    pt_relros: list[tuple[int, int, int]] = []  # (offset, vaddr, memsz)

    if e_phnum > 0:
        if e_phentsize < 56:
            raise UnableError("E_INVALID_ELF", f"Invalid ELF64 phentsize ({e_phentsize}): {entry_path}")
        ph_end = e_phoff + e_phnum * e_phentsize
        if ph_end > len(data):
            raise UnableError("E_INVALID_ELF", f"Truncated ELF64 program header table: {entry_path}")
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                endian + "IIQQQQQQ", data, off
            )
            if p_type == PT_LOAD:
                pt_loads.append((p_flags, p_offset, p_vaddr, p_filesz, p_memsz, p_align))
            elif p_type == PT_GNU_RELRO:
                pt_relros.append((p_offset, p_vaddr, p_memsz))

    # Parse section headers
    sections: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    if e_shnum > 0:
        if e_shentsize < 64:
            raise UnableError("E_INVALID_ELF", f"Invalid ELF64 shentsize ({e_shentsize}): {entry_path}")
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end > len(data):
            raise UnableError("E_INVALID_ELF", f"Truncated ELF64 section header table: {entry_path}")
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            sections.append(struct.unpack_from(endian + "IIQQQQIIQQ", data, off))

    shstrtab = b""
    if 0 <= e_shstrndx < len(sections):
        _n, _t, _f, _a, sh_offset, sh_size, _l, _i, _al, _es = sections[e_shstrndx]
        if sh_offset + sh_size <= len(data) and sh_size <= MAX_SCAN_SECTION_BYTES:
            shstrtab = data[sh_offset : sh_offset + sh_size]

    named_sections: dict[str, tuple[int, int, int, int, int, int, int, int, int, int]] = {}
    for sec in sections:
        sec_name = _read_cstr(shstrtab, sec[0])
        if sec_name and sec_name not in named_sections:
            named_sections[sec_name] = sec

    def _slice_section(sec: tuple[int, int, int, int, int, int, int, int, int, int], cap: int) -> tuple[bytes, bool]:
        sh_offset, sh_size = sec[4], sec[5]
        if sh_offset >= len(data) or sh_size == 0:
            return b"", False
        available = min(sh_size, len(data) - sh_offset)
        truncated = available > cap
        read_len = min(available, cap)
        return data[sh_offset : sh_offset + read_len], truncated

    imported_syms: set[str] = set()
    all_syms: set[str] = set()
    dynstr_bytes = b""

    for sec in sections:
        sh_type = sec[1]
        if sh_type not in (SHT_DYNSYM, SHT_SYMTAB):
            continue
        sh_link = sec[6]
        sh_entsize = sec[9] or 24
        if sh_entsize < 24:
            continue
        strtab = b""
        if 0 <= sh_link < len(sections):
            strtab, _ = _slice_section(sections[sh_link], MAX_SCAN_SECTION_BYTES)
        elif sh_type == SHT_DYNSYM and ".dynstr" in named_sections:
            strtab, _ = _slice_section(named_sections[".dynstr"], MAX_SCAN_SECTION_BYTES)
        elif sh_type == SHT_SYMTAB and ".strtab" in named_sections:
            strtab, _ = _slice_section(named_sections[".strtab"], MAX_SCAN_SECTION_BYTES)

        if sh_type == SHT_DYNSYM and strtab:
            dynstr_bytes = strtab

        sym_bytes, _ = _slice_section(sec, MAX_SCAN_SECTION_BYTES)
        for off in range(0, len(sym_bytes) - (len(sym_bytes) % sh_entsize), sh_entsize):
            st_name, _st_info, _st_other, st_shndx, _st_value, _st_size = struct.unpack_from(
                endian + "IBBHQQ", sym_bytes, off
            )
            raw_name = _read_cstr(strtab, st_name)
            if not raw_name:
                continue
            sym_name = _strip_sym_version(raw_name)
            all_syms.add(sym_name)
            if sh_type == SHT_DYNSYM and st_shndx == SHN_UNDEF:
                imported_syms.add(sym_name)

    # PT201 analysis: mmap-family imports without sysconf / getpagesize
    imported_mmap = sorted(MEMORY_MAPPING_APIS & imported_syms)
    imported_page_query = sorted(PAGE_QUERY_APIS & imported_syms)
    imported_getauxval = "getauxval" in imported_syms

    # PT202 analysis: PT_LOAD alignment/congruence & PT_GNU_RELRO RW overlap
    pt_load_min_align: int | None = min((s[5] for s in pt_loads), default=None)
    misaligned_loads: list[str] = []
    incongruent_loads: list[str] = []
    for idx, (_flags, p_offset, p_vaddr, _p_filesz, _p_memsz, p_align) in enumerate(pt_loads):
        if p_align < PAGE_SIZE_16K or (p_align & (p_align - 1)) != 0:
            misaligned_loads.append(f"PT_LOAD[{idx}] p_align=0x{p_align:x} ({p_align})")
        if (p_vaddr & PAGE_MASK_16K) != (p_offset & PAGE_MASK_16K):
            incongruent_loads.append(
                f"PT_LOAD[{idx}] vaddr=0x{p_vaddr:x}%16K!=offset=0x{p_offset:x}%16K"
            )
    pt_load_aligned_16k = bool(pt_loads) and not misaligned_loads and not incongruent_loads

    relro_present = bool(pt_relros)
    relro_end_vaddr: str | None = None
    relro_end_aligned_16k: bool | None = None
    relro_rw_overlap = False
    relro_details: list[str] = []

    if pt_relros:
        relro_end_aligned_16k = True
        for _r_off, r_vaddr, r_memsz in pt_relros:
            r_end = r_vaddr + r_memsz
            relro_end_vaddr = f"0x{r_end:x}"
            if (r_end & PAGE_MASK_16K) != 0:
                relro_end_aligned_16k = False
                page_start = r_end & ~PAGE_MASK_16K
                page_end = page_start + PAGE_SIZE_16K
                for l_idx, (l_flags, _l_off, l_vaddr, _l_filesz, l_memsz, _l_align) in enumerate(pt_loads):
                    if not (l_flags & PF_W):
                        continue
                    l_end = l_vaddr + l_memsz
                    overlap_start = max(l_vaddr, r_end)
                    overlap_end = min(l_end, page_end)
                    if overlap_start < overlap_end:
                        relro_rw_overlap = True
                        relro_details.append(
                            f"RELRO end=0x{r_end:x} shares 16KB page [0x{page_start:x},0x{page_end:x}) "
                            f"with writable PT_LOAD[{l_idx}] [0x{l_vaddr:x},0x{l_end:x})"
                        )

    # PT203 analysis: allocator signatures + raw .text immediate heuristic
    alloc_hits: set[str] = set()
    for sym in sorted(all_syms):
        for alloc_name, pat in _ALLOCATOR_SYMBOL_RULES:
            if pat.search(sym):
                alloc_hits.add(f"{alloc_name} (symbol:{sym})")
                break

    if not alloc_hits and dynstr_bytes:
        for raw_token in dynstr_bytes.split(b"\x00"):
            if not raw_token:
                continue
            tok = raw_token.decode("utf-8", errors="replace")
            for alloc_name, pat in _ALLOCATOR_SYMBOL_RULES:
                if pat.search(tok):
                    alloc_hits.add(f"{alloc_name} (.dynstr:{tok})")
                    break

    for sec in sections:
        sec_name = _read_cstr(shstrtab, sec[0])
        if sec_name == ".rodata" or sec_name.startswith(".rodata."):
            ro_bytes, _ = _slice_section(sec, MAX_SCAN_SECTION_BYTES)
            for alloc_name, pat in _ALLOCATOR_RODATA_RULES:
                if pat.search(ro_bytes):
                    alloc_hits.add(f"{alloc_name} ({sec_name})")

    text_hits = 0
    text_samples: list[str] = []
    text_truncated = False
    if e_machine in (EM_AARCH64, EM_X86_64):
        for sec in sections:
            sec_name = _read_cstr(shstrtab, sec[0])
            if sec_name == ".text" or sec_name.startswith(".text."):
                t_bytes, trunc = _slice_section(sec, MAX_SCAN_SECTION_BYTES)
                if trunc:
                    text_truncated = True
                if e_machine == EM_AARCH64 and ei_data == ELFDATA2LSB:
                    h, s = _scan_aarch64_immediates(t_bytes, sec[3])
                elif e_machine == EM_X86_64 and ei_data == ELFDATA2LSB:
                    h, s = _scan_x86_64_immediates(t_bytes, sec[3])
                else:
                    h, s = 0, []
                text_hits += h
                for sample in s:
                    if len(text_samples) < MAX_IMMEDIATE_SAMPLES:
                        text_samples.append(sample)

    machine_name = MACHINE_NAMES.get(e_machine, f"EM_{e_machine}")
    audit = ElfAuditResult(
        entry_path=entry_path,
        abi=resolved_abi,
        ei_class=64,
        e_machine=e_machine,
        machine_name=machine_name,
        size_bytes=len(data),
        sha256=digest,
        is_elf64=True,
        pt_load_count=len(pt_loads),
        pt_load_min_align=pt_load_min_align,
        pt_load_aligned_16k=pt_load_aligned_16k,
        pt_load_incongruent=bool(incongruent_loads),
        relro_present=relro_present,
        relro_end_vaddr=relro_end_vaddr,
        relro_end_aligned_16k=relro_end_aligned_16k,
        relro_rw_overlap=relro_rw_overlap,
        imported_mmap_apis=imported_mmap,
        imported_page_query_apis=imported_page_query,
        imported_getauxval=imported_getauxval,
        allocator_indicators=sorted(alloc_hits),
        text_immediate_hits=text_hits,
        text_immediate_samples=text_samples,
        text_scan_truncated=text_truncated,
    )

    findings: list[Finding] = []

    # Emit PT201
    if imported_mmap and not imported_page_query:
        align_callout = (
            "PASSES readelf PT_LOAD p_align >= 16384 yet triggers PT201!"
            if pt_load_aligned_16k
            else "PT_LOAD is also unaligned."
        )
        aux_note = (
            " Note: `getauxval` is imported (it may query `AT_PAGESZ`, verify manually)."
            if imported_getauxval
            else ""
        )
        findings.append(
            Finding(
                rule_id="PT201",
                rule_name="mmap-without-page-query",
                family="PT2xx",
                severity="high",
                confidence="heuristic_high",
                location=f"{entry_path}:.dynsym",
                line=None,
                message=(
                    f"ELF64 binary imports {', '.join(imported_mmap)} without importing "
                    f"`getpagesize` or `sysconf`. {align_callout}{aux_note}"
                ),
                detail=(
                    f"abi={resolved_abi}, machine={machine_name}, pt_load_min_align={pt_load_min_align}, "
                    f"imported_mmap={imported_mmap}, imported_page_query=[], getauxval={imported_getauxval}"
                ),
                snippet=f".dynsym UND: {', '.join(imported_mmap)} (no sysconf/getpagesize)",
                remediation=(
                    "Heuristic import-gap signal — verify via disassembly or a 16 KB Android emulator. "
                    "Replace hardcoded 4096 lengths/offsets with `sysconf(_SC_PAGESIZE)` or `getpagesize()`."
                ),
            )
        )

    # Emit PT202
    if misaligned_loads or incongruent_loads:
        issues = misaligned_loads + incongruent_loads
        findings.append(
            Finding(
                rule_id="PT202",
                rule_name="pt-load-alignment",
                family="PT2xx",
                severity="medium",
                confidence="high",
                location=f"{entry_path}:PT_LOAD",
                line=None,
                message=f"ELF64 PT_LOAD segment fails 16 KB alignment or congruence check ({len(issues)} issue(s)).",
                detail="; ".join(issues),
                snippet=issues[0],
                remediation=(
                    "Rebuild with NDK r28+ (default 16 KB) or NDK r27 + `-Wl,-z,max-page-size=16384` "
                    "and `-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON`."
                ),
            )
        )

    if relro_rw_overlap:
        findings.append(
            Finding(
                rule_id="PT202",
                rule_name="relro-rw-page-overlap",
                family="PT2xx",
                severity="medium",
                confidence="medium",
                location=f"{entry_path}:PT_GNU_RELRO",
                line=None,
                message=(
                    "PT_GNU_RELRO segment end is not 16 KB-aligned and overlaps a writable PT_LOAD segment "
                    "inside the same 16 KB page boundary."
                ),
                detail="; ".join(relro_details),
                snippet=relro_details[0],
                remediation=(
                    "Relink with LLD >= 18 / NDK r27+ using `-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384` "
                    "so RELRO ends on a 16 KB boundary and never shares a page with writable .data/.bss."
                ),
            )
        )

    # Emit PT203
    if alloc_hits:
        sorted_hits = sorted(alloc_hits)
        findings.append(
            Finding(
                rule_id="PT203",
                rule_name="allocator-signature",
                family="PT2xx",
                severity="medium",
                confidence="heuristic_medium",
                location=f"{entry_path}:symbols/.rodata",
                line=None,
                message=(
                    f"Detected custom allocator/runtime signature(s): {', '.join(sorted_hits[:4])}. "
                    "Older releases hardcode 4 KB arenas/slabs."
                ),
                detail=f"indicators={sorted_hits}",
                snippet=sorted_hits[0],
                remediation=(
                    "Heuristic signature check (modern versions may support 16 KB). Confirm the embedded allocator "
                    "was compiled with dynamic page-size support (`sysconf(_SC_PAGESIZE)`) or 16 KB page config."
                ),
            )
        )

    if text_hits > 0:
        trunc_note = " (section scan truncated at 4 MiB)" if text_truncated else ""
        findings.append(
            Finding(
                rule_id="PT203",
                rule_name="text-page-size-immediate",
                family="PT2xx",
                severity="medium",
                confidence="heuristic_low_medium",
                location=f"{entry_path}:.text",
                line=None,
                message=(
                    f"Heuristic .text scan found {text_hits} raw {machine_name} immediate pattern(s) matching "
                    f"0x1000/0xfff{trunc_note}. NOT full disassembly."
                ),
                detail="; ".join(text_samples),
                snippet=text_samples[0],
                remediation=(
                    "Raw instruction/byte pattern heuristic only — NOT full disassembly (4096 also appears in "
                    "buffer sizes or stack frames). Inspect surrounding code or smoke-test on a 16 KB emulator."
                ),
            )
        )

    return audit, findings
