# fs-sandbox-mcp — a filesystem MCP server that actually stays in its box

A drop-in filesystem server for AI agents with a **declarative policy**, a **tamper-evident audit log**, **dry-run** writes and **undo**.

## Why
Path confinement is where filesystem servers break. Real advisories in 2025-2026:
- **CVE-2025-53110**: a prefix string check let `/allowed_dir_extra` pass as inside `/allowed_dir`.
- **CVE-2025-53109**: symlinks inside an allowed folder escaped the sandbox.
- **CVE-2025-67366** (another server): paths validated *before* resolving symlinks.

fs-sandbox-mcp canonicalizes every path (symlinks resolved, also for files that don't exist yet) and compares by path components. Each of these bug classes has a regression test in this repo, run on Linux and Windows (junctions).

## Features
- **Policy file**: roots with `ro`/`rw` mode, deny patterns (`.env`, `*.pem`, `.git`...), max file size.
- **Audit log** (JSONL, hash-chained): every read, write, denial and undo; edits or deletions in the log are detectable.
- **Dry-run** for writes; **undo_last_write** restores or removes.
- Tools: `read_file`, `list_dir`, `write_file`, `undo_last_write`.

## Quickstart
```bash
FS_SANDBOX_POLICY=./policy.json npx -y @cardinelabs/fs-sandbox-mcp
```
Example policy: `policy.example.json`.

```json
{ "mcpServers": { "fs-sandbox": { "command": "npx", "args": ["-y", "@cardinelabs/fs-sandbox-mcp"], "env": { "FS_SANDBOX_POLICY": "/path/policy.json" } } } }
```

## Limits
Text files only; no file watching; undo keeps the history of the current session only.
