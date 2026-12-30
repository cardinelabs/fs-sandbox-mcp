# Changelog

## 0.2.5 — 2026-12-30
- Package metadata: Cardine Labs as author and licence holder. No code changes.

## 0.2.4 — 2026-12-29
- New icon and branding. No code changes.

## 0.2.3 — 2026-12-19 (security fix)

**Security: a dangling symlink inside an allowed root let `write_file` create a file outside the roots.** Versions 0.1.0 to 0.2.2 are affected; upgrade to 0.2.3.
A symlink whose target did not exist yet (for example `notes.txt -> ../outside/new.txt`) was treated as a new file inside the root; on write, the operating system followed the link and created the file outside. Links to existing files and folders were already blocked. Anything that can place a symlink in the workspace (a cloned repository, an unpacked archive) could use this to make a later `write_file` create files such as shell startup files elsewhere on disk. Reported privately by a security researcher: thank you.

The whole confinement layer was reviewed and rewritten:
- Paths are resolved one component at a time with `lstat`/`readlink`, following every link (dangling, relative, chained, Windows junctions) as the OS would. Loops and more than 40 links are refused with `BAD_PATH`.
- Files are opened without following a final link and checked after opening; a link swapped in between the check and the open is refused with the new `CHANGED` code. New files are created exclusively.
- Hard-linked files (more than one link) are refused for reads and writes.
- Undo re-checks the path, never follows a link put in place of the written file, and only removes the very file the server created.
- The audit log and undo folder are refused at startup if they are links or junctions, so a planted `.fs-sandbox` link cannot redirect the server's own writes outside the sandbox.
- Deny patterns are case-insensitive; on Windows, alternate data streams, trailing dots/spaces and device names are refused.
- When roots are nested, the most specific root decides the mode, so a read-only folder inside a writable one stays read-only (before, the first matching root in the policy won).
- 22 new regression tests (28 in total) and an end-to-end escape check through a real MCP session (`scripts/escape-e2e.mjs`).
- Added SECURITY.md with private reporting instructions.
- Dependencies: zod 4.6.7 (GHSA-mrhx-c7xc-m3w5) and cross-spawn 7.1.2 (via the MCP SDK; GHSA-ghv9-86vm-4v8m and related). `npm audit` reports 0 vulnerabilities.
- Claude Desktop bundle rebuilt as `fs-sandbox-0.2.3.mcpb` (the 0.2.0 bundle contains the vulnerable code); the Claude Code plugin now requires 0.2.3.

## 0.2.2 — 2026-12-05
- Rewritten README: install guides for Claude Desktop, Claude Code, Cursor and VS Code, security model with CVE regression tests, comparison with the official filesystem server, troubleshooting and FAQ. No code changes.

## 0.2.1 — 2026-11-24
- Registered in the official MCP Registry (mcpName io.github.cardinelabs/fs-sandbox-mcp).

## 0.2.0 — 2026-11-23
- Zero-config mode: `FS_SANDBOX_RW_DIR` and optional `FS_SANDBOX_RO_DIR` instead of a policy file; secrets and `.fs-sandbox` denied by default.
- Tool annotations (title, readOnlyHint, destructiveHint) for clients and directories.
- Claude Desktop bundle (`.mcpb`) and Claude Code plugin.
- Privacy policy in the README.

## 0.1.3 — 2026-11-23
- License holder: Cardine Labs.

## 0.1.1 — 2026-11-23
- All messages and tool descriptions in English.

## 0.1.0 — 2026-11-22
- First release: declarative policy (ro/rw roots, deny patterns, size limit), path canonicalization with symlink resolution (also for files that don't exist yet), component-based containment, hash-chained JSONL audit log, dry-run writes, undo of the last write.
- Tools: read_file, list_dir, write_file, undo_last_write.
- Regression tests for the string-prefix (CVE-2025-53110 class) and symlink escape (CVE-2025-53109 class) bug classes, on Linux and Windows (junctions).
