# Contributing to pagetrap

Thank you for helping catch Android 16 KB `PAGE_SIZE=4096` runtime traps before they crash on real devices.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/pagetrap/` strictly on the Python 3.11+ standard library (no `objdump`, NDK, Gradle, or pip runtime packages).
2. **100% offline & deterministic core**: `scan` must never make network calls, mutate input artifacts/sources, or execute untrusted binaries.
3. **Fail-closed safety guards**: enforce `--max-file-bytes`, `--max-entries`, zip-slip/duplicate/symlink/encrypted/zip-bomb rejection, symlink/reparse-point and path-traversal rejection (`exit 2`), and create-only `--out` directories.
4. **Honest heuristic labels & compact synthetic fixtures**: never claim full disassembly or runtime 16 KB execution guarantees; never commit real host paths, secrets, or proprietary binaries in `examples/` or `tests/`. Keep bundled fixtures tiny and reproducible via `examples/build_fixtures.py`.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
