# Changelog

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
- License holder: Edoardo D'Alesio (Cardine Labs).

## 0.1.1 — 2026-11-23
- All messages and tool descriptions in English.

## 0.1.0 — 2026-11-22
- First release: declarative policy (ro/rw roots, deny patterns, size limit), path canonicalization with symlink resolution (also for files that don't exist yet), component-based containment, hash-chained JSONL audit log, dry-run writes, undo of the last write.
- Tools: read_file, list_dir, write_file, undo_last_write.
- Regression tests for the string-prefix (CVE-2025-53110 class) and symlink escape (CVE-2025-53109 class) bug classes, on Linux and Windows (junctions).
