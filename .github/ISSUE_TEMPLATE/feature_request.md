---
name: Feature request
about: Suggest a new Android 16 KB trap rule or safety enhancement aligned with pagetrap's zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the Android 16 KB runtime or build trap gap.

## Proposed CLI / Rule Design
Include proposed rule ID (`PT1xx` / `PT2xx` / `PT3xx`), severity, confidence level, exit codes (`0` / `1` / `2`), and remediation wording.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (no `objdump`, NDK, Gradle, or pip runtime deps).
- [ ] Preserves fail-closed bounds, symlink/zip-slip/zip-bomb rejection, create-only `--out` safety, and `<USER_HOME>` + `<REDACTED_SECRET>` redaction.
