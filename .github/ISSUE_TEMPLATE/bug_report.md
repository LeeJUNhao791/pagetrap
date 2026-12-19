---
name: Bug report
about: Report a reproducible parser bug, false positive/negative, or safety issue in pagetrap
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic `.so`, `.aar`, `.apk`, `.aab`, or C/C++/Rust/CMake snippet (no proprietary binaries or private host paths) and exact `pagetrap` command:

```bash
PYTHONPATH=src python -B -m pagetrap scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `PT101`–`PT203`):
- **Actual**:

## Environment
- OS:
- Python version:
- `pagetrap --version`:
