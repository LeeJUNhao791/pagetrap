"""Typed error hierarchy for pagetrap's strict three-state exit contract (0 / 1 / 2)."""

from __future__ import annotations


class PagetrapError(Exception):
    """Base error carrying a machine-readable error code and CLI exit code."""

    exit_code: int = 2

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UnableError(PagetrapError):
    """Invalid args, missing/corrupt/oversized/unsafe/non-applicable input, or existing --out (exit 2)."""

    exit_code = 2
