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

**Zero config.** Point it at one writable folder (and, optionally, one read-only folder):
```json
{ "mcpServers": { "fs-sandbox": { "command": "npx", "args": ["-y", "@cardinelabs/fs-sandbox-mcp"],
  "env": { "FS_SANDBOX_RW_DIR": "/path/to/workspace", "FS_SANDBOX_RO_DIR": "/path/to/docs" } } } }
```
Secrets (`.env`, keys, `.git`) are denied by default and the audit log goes to `.fs-sandbox/audit.jsonl` inside the writable folder.

**Full policy.** For several roots, custom deny patterns or a size limit, use a policy file (example: `policy.example.json`):
```bash
FS_SANDBOX_POLICY=./policy.json npx -y @cardinelabs/fs-sandbox-mcp
```

**Claude Desktop.** Download `fs-sandbox-<version>.mcpb` from the [releases](https://github.com/cardinelabs/fs-sandbox-mcp/releases), double-click it and pick the folders.

**Claude Code.** Install the plugin from this repository:
```bash
/plugin marketplace add cardinelabs/fs-sandbox-mcp
/plugin install fs-sandbox@cardinelabs
```
The plugin confines the agent to the current project folder.

## Limits
Text files only; no file watching; undo keeps the history of the current session only.

## Privacy Policy

fs-sandbox-mcp runs entirely on your machine. It collects no telemetry and sends nothing over the network.

- **Data collected:** none by us. The server reads and writes only files inside the folders you configure.
- **Use and storage:** the audit log (`.fs-sandbox/audit.jsonl`) and undo copies are stored locally, inside your writable folder.
- **Third-party sharing:** none. File contents reach only the AI client you connected (for example Claude), under that client's own privacy policy.
- **Retention:** local files stay until you delete them; undo history lasts for the current session.
- **Contact:** open an issue at https://github.com/cardinelabs/fs-sandbox-mcp/issues.
