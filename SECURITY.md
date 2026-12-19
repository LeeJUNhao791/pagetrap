# Security Policy

## Scope

`pagetrap` is an offline, deterministic static scanner for Android native binaries (`.so`, `.aar`, `.apk`, `.aab`) and C/C++/Rust/build source trees. It never executes scanned binaries, never invokes `objdump`/Gradle/NDK, never mutates input files, and makes zero network calls.

### Security Guarantees & Known Boundaries

- **Fail-closed input & archive bounds**: All inputs enforce `--max-file-bytes` (default 256 MiB) and `--max-entries` (default 10,000) before inspection. ZIP containers (`.aar`, `.apk`, `.aab`) reject `..` zip-slip paths, absolute/drive paths, duplicate or colliding member names, symlink entries, encrypted entries, and decompression-amplification bombs (`exit 2`).
- **Path traversal, symlink & create-only guards**: `<target>`, `--src`, every directory entry walked during recursive scans, and `--out` reject `..` path traversal, POSIX symlinks, and Windows reparse points/junctions (`exit 2`). `--out <new-dir>` strictly refuses any existing path, even an empty directory.
- **Mandatory redaction & zero-script CSP HTML**: All outputs (`stdout`, `stderr`, `report.json`, `report.md`, `report.html`) redact OS user home paths (`C:\Users\*`, `D:/Users/*`, `/Users/*`, `/home/*`) to `<USER_HOME>`, scrub recognized secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xoxb-`) to `<REDACTED_SECRET>`, escape HTML entities, and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'none'` in `report.html`.
- **Static heuristic boundary**: `PT201` (symbol-import gap) and `PT203` (allocator signatures & raw `.text` immediate scan) are heuristic static checks—not full disassembly or symbolic execution. A `pass` (`exit 0`) does not replace testing on a real Android 16 KB emulator or device.

## Reporting a Vulnerability

Please report parser crashes, zip-bomb bypasses, path-traversal/symlink escapes, or redaction leaks via GitHub Security Advisories with a minimal synthetic reproduction containing no proprietary binaries, credentials, or host paths.
