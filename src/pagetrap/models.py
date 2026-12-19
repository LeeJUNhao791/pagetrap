"""Structured data models for pagetrap findings, ELF64 audits, and scan reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

PAGE_SIZE_16K = 16384
PAGE_MASK_16K = PAGE_SIZE_16K - 1


@dataclass(frozen=True)
class Finding:
    """Single deterministic rule finding (PT1xx source/build or PT2xx ELF64 binary)."""

    rule_id: str
    rule_name: str
    family: str
    severity: str
    confidence: str
    location: str
    line: int | None
    message: str
    detail: str
    snippet: str
    remediation: str
    blocking: bool = False

    def with_blocking(self, fail_on: str) -> "Finding":
        is_blocking = SEVERITY_RANK.get(self.severity, 0) >= SEVERITY_RANK.get(fail_on, 2)
        return Finding(
            rule_id=self.rule_id,
            rule_name=self.rule_name,
            family=self.family,
            severity=self.severity,
            confidence=self.confidence,
            location=self.location,
            line=self.line,
            message=self.message,
            detail=self.detail,
            snippet=self.snippet,
            remediation=self.remediation,
            blocking=is_blocking,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ElfAuditResult:
    """Summary of one parsed ELF64 .so binary."""

    entry_path: str
    abi: str
    ei_class: int
    e_machine: int
    machine_name: str
    size_bytes: int
    sha256: str
    is_elf64: bool
    pt_load_count: int = 0
    pt_load_min_align: int | None = None
    pt_load_aligned_16k: bool = False
    pt_load_incongruent: bool = False
    relro_present: bool = False
    relro_end_vaddr: str | None = None
    relro_end_aligned_16k: bool | None = None
    relro_rw_overlap: bool = False
    imported_mmap_apis: list[str] = field(default_factory=list)
    imported_page_query_apis: list[str] = field(default_factory=list)
    imported_getauxval: bool = False
    allocator_indicators: list[str] = field(default_factory=list)
    text_immediate_hits: int = 0
    text_immediate_samples: list[str] = field(default_factory=list)
    text_scan_truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
