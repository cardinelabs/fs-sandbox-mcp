<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/cardinelabs/fs-sandbox-mcp/main/assets/firma-arancio-su-scuro.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/cardinelabs/fs-sandbox-mcp/main/assets/firma-arancio-su-chiaro.png">
  <img src="https://raw.githubusercontent.com/cardinelabs/fs-sandbox-mcp/main/assets/firma-arancio-su-chiaro.png" alt="Cardine Labs" width="360">
</picture>

# fs-sandbox-mcp — Secure Filesystem MCP Server with Audit Log, Dry-Run and Undo

A filesystem server for AI agents (Claude Desktop, Claude Code, Cursor, VS Code and any MCP client) that **stays inside the folders you allow**. You declare which folders are read-only and which are writable, secrets such as `.env`, private keys and `.git` are refused by default, every read and write is recorded in a **tamper-evident audit log**, writes can be **previewed with a dry run**, and the last write can be **undone**.

[![cardinelabs/fs-sandbox-mcp MCP server](https://glama.ai/mcp/servers/cardinelabs/fs-sandbox-mcp/badges/score.svg)](https://glama.ai/mcp/servers/cardinelabs/fs-sandbox-mcp)

**Contents:** [What it does](#what-does-fs-sandbox-mcp-do) · [Who it is for](#who-is-it-for) · [Install](#install) · [Configuration](#configuration) · [Tools](#tools) · [Security model](#security-model) · [Examples](#examples) · [Comparison](#comparison-with-the-official-filesystem-server) · [Limits](#what-it-does-not-do) · [Troubleshooting](#troubleshooting) · [FAQ](#faq) · [Privacy policy](#privacy-policy) · [Other Cardine Labs tools](#other-cardine-labs-tools)

## Try it on Glama

On the [Glama listing](https://glama.ai/mcp/servers/cardinelabs/fs-sandbox-mcp) you can browse the server's tools, check its quality score and test it online with [MCP Inspector](https://glama.ai/mcp/inspector).

## What does fs-sandbox-mcp do?

When you give an AI assistant access to your files, the filesystem server is the only thing standing between the model and the rest of your disk. Path confinement is exactly where filesystem servers have broken in practice: in 2025 and 2026 several MCP servers shipped bugs that let a crafted path or a symlink escape the allowed folder. fs-sandbox-mcp is built around that problem.

- **Declarative policy.** A small JSON file (or two environment variables) lists the root folders, each `ro` (read-only) or `rw` (read-write), the names that are always denied and the maximum file size.
- **Real path confinement.** Every path is canonicalized, with symlinks resolved, also for files that do not exist yet, and compared **by path components**, not by string prefix.
- **Secrets denied by default.** `.git`, `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*` and the server's own `.fs-sandbox` folder are refused anywhere in the tree.
- **Tamper-evident audit log.** Every read, write, denial, dry run and undo is appended to a JSONL file where each line stores the hash of the previous one. Edits or deletions in the log are detectable.
- **Dry-run writes.** `write_file` with `dryRun: true` reports what would happen (path, created or overwritten, size) without touching the disk.
- **Undo.** `undo_last_write` restores the previous content of the file, or removes the file if the last write created it.
- **Runs locally, no telemetry.** Nothing is sent over the network.

## Who is it for

- **Developers** who let Claude Code, Cursor or VS Code agents edit files but want a hard boundary around the project and an audit trail of what the agent touched.
- **Teams and security reviewers** who must show which files an AI assistant read or changed, and prove the log was not edited.
- **Writers, analysts and researchers using Claude Desktop** who want the assistant to read a folder of documents and write drafts in another, without access to anything else.
- **Educators and workshop organizers** who give students an AI assistant with a safe sandbox folder.
- **Agent builders** who need a filesystem tool with predictable, testable confinement for automated pipelines.

## Install

Requires **Node.js 22.18 or newer**. The package is published on npm as `@cardinelabs/fs-sandbox-mcp` and registered in the official MCP Registry as `io.github.cardinelabs/fs-sandbox-mcp`.

**Claude Desktop (one-click bundle).** Download `fs-sandbox-<version>.mcpb` from the [GitHub releases](https://github.com/cardinelabs/fs-sandbox-mcp/releases), double-click it and choose the writable folder (and, optionally, a read-only folder) in the dialog.

**Claude Desktop (manual configuration).** Add this to `claude_desktop_config.json` and restart Claude:

```json
{
  "mcpServers": {
    "fs-sandbox": {
      "command": "npx",
      "args": ["-y", "@cardinelabs/fs-sandbox-mcp"],
      "env": { "FS_SANDBOX_RW_DIR": "/path/to/workspace", "FS_SANDBOX_RO_DIR": "/path/to/docs" }
    }
  }
}
```

**Claude Code (plugin).** The plugin confines the agent to the current project folder:

```bash
/plugin marketplace add cardinelabs/fs-sandbox-mcp
/plugin install fs-sandbox@cardinelabs
```

**Claude Code (command line).**

```bash
claude mcp add fs-sandbox --env FS_SANDBOX_RW_DIR="$PWD" -- npx -y @cardinelabs/fs-sandbox-mcp
```

**Cursor.** In `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project):

```json
{
  "mcpServers": {
    "fs-sandbox": {
      "command": "npx",
      "args": ["-y", "@cardinelabs/fs-sandbox-mcp"],
      "env": { "FS_SANDBOX_RW_DIR": "/path/to/project" }
    }
  }
}
```

**VS Code (GitHub Copilot agent mode and other MCP extensions).** In `.vscode/mcp.json`:

```json
{
  "servers": {
    "fs-sandbox": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@cardinelabs/fs-sandbox-mcp"],
      "env": { "FS_SANDBOX_RW_DIR": "${workspaceFolder}" }
    }
  }
}
```

Any other MCP client that can start a stdio server works the same way: run `npx -y @cardinelabs/fs-sandbox-mcp` with one of the configurations below.

## Configuration

**Zero-config mode.** Set two environment variables:

| Variable | Required | Meaning |
|---|---|---|
| `FS_SANDBOX_RW_DIR` | yes (unless a policy file is used) | The writable folder. |
| `FS_SANDBOX_RO_DIR` | no | An extra read-only folder. |

In this mode secrets are denied by default (`.git`, `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `.fs-sandbox`), the file size limit is 1,000,000 bytes, and the audit log is written to `.fs-sandbox/audit.jsonl` inside the writable folder.

**Policy file.** For several roots, custom deny patterns or another size limit, point `FS_SANDBOX_POLICY` to a JSON file:

```json
{
  "roots": [
    { "path": "./workspace", "mode": "rw" },
    { "path": "./docs", "mode": "ro" }
  ],
  "denyGlobs": [".git", ".env", "*.pem", "*.key", "id_rsa*"],
  "maxFileBytes": 1000000,
  "auditFile": "./.fs-sandbox/audit.jsonl",
  "stateDir": "./.fs-sandbox"
}
```

```bash
FS_SANDBOX_POLICY=./policy.json npx -y @cardinelabs/fs-sandbox-mcp
```

| Key | Meaning |
|---|---|
| `roots[]` | Allowed folders with `mode` `ro` or `rw`. Anything outside them is refused. |
| `denyGlobs` | Names or patterns refused in any path segment (for example `.git` blocks `repo/.git/config`). |
| `maxFileBytes` | Largest file that can be read or written. |
| `auditFile` | Where the hash-chained audit log is appended. |
| `stateDir` | Where undo copies are kept. |

The example file ships with the package as `policy.example.json`.

## Tools

| Tool | What it does | Annotations |
|---|---|---|
| `read_file` | Reads a text file inside the allowed roots. | read-only |
| `list_dir` | Lists a directory inside the allowed roots. | read-only |
| `write_file` | Writes a file in a `rw` root. `dryRun: true` shows what would happen without writing. | destructive, idempotent |
| `undo_last_write` | Restores the previous file, or removes the file the last write created. | destructive |

Tool annotations (`readOnlyHint`, `destructiveHint`) let clients ask for confirmation only on writes. Each refusal returns a clear error such as `Denied by policy: .env` or an "outside the allowed roots" message, and is logged.

## Security model

**Threats it addresses.** A model (or a prompt injection inside a document) asks the server to read or write outside the allowed folders, to read secrets, or to hide what it did.

**How confinement works.**

1. The requested path is resolved against the roots and **canonicalized one component at a time**: `..` segments are removed and every **symlink and Windows junction is followed exactly as the operating system would follow it**, including links whose target does not exist yet (*dangling* links), chains of links and links with relative targets. Loops and more than 40 links in one lookup are refused. For a file that does not exist yet, everything up to the first missing name is resolved this way, so a new file cannot be created through a link that points outside.
2. The canonical path is compared with each canonical root **by path components**. `/allowed_extra/file` is not inside `/allowed`, even though the string starts the same way.
3. Every segment is checked against `denyGlobs`.
4. The root's mode is checked (`ro` refuses writes) and the size limit is applied.
5. The file is then opened **without following a symlink in the last component**, and the open file is checked against the approved path (same file, no link swapped in, a regular file with a single hard link). If anything changed between the check and the open, the operation is refused with `CHANGED`. A file that is hard-linked elsewhere is refused, because its content may also live outside the roots.
6. New files are created exclusively, so a name that already exists (a dangling link included) is never written through. Undo re-checks the path and only removes the file the server itself created.
7. The server's own state (`.fs-sandbox/`, audit log, undo copies) is refused at startup if it is a link or junction, so a planted link (for example in a cloned repository) cannot redirect the server's own writes.
8. The outcome (allowed, denied, dry run, undo) is appended to the audit log.

Deny patterns are matched case-insensitively (`.ENV` is `.env` on Windows and macOS). On Windows, alternate data streams (`file:stream`), names ending in a dot or space and reserved device names (`NUL`, `COM1`) are refused.

**Regression tests for real bug classes.** Advisories published in 2025-2026 for MCP filesystem servers include:

- **CVE-2025-53110**: a string-prefix check let `/allowed_dir_extra` pass as inside `/allowed_dir`.
- **CVE-2025-53109**: symlinks inside an allowed folder could escape the sandbox.
- **CVE-2025-67366** (another server): paths validated *before* resolving symlinks.
- **Dangling symlinks** (fixed in fs-sandbox-mcp 0.2.3): a link to a file outside the roots that does not exist yet was treated as a new file inside the root, so `write_file` could create a file outside. See the [changelog](CHANGELOG.en.md) and [SECURITY.md](SECURITY.md).

The test suite (`npm test`, Node's built-in test runner) contains a test for each class: string prefix (`/allowed_extra` is not inside `/allowed`), `../` traversal, a symlink to the outside blocked for reads and writes **including new files**, **dangling links** (absolute, relative and to folders), **chains and loops of links**, **hard links**, links **swapped in between the check and the open**, undo after a swap, planted links in the server's state folder, case and Windows name tricks, read-only roots (also nested inside a writable one) and deny patterns, write plus dry run plus undo, and an audit log that verifies intact and then **detects tampering** after a line is edited. `scripts/escape-e2e.mjs` repeats the main escapes through a real MCP session. The tests run on Linux and on Windows, where junctions are used for folder links and file-link tests are skipped when the account may not create symlinks.

**Audit log format.** Each JSONL line contains the time, the tool, the canonical path, the outcome, a detail, the hash of the previous line (`prev`) and its own SHA-256 `hash`. Changing or deleting any line breaks the chain from that point; the verification function reports the first broken line.

**What it does not protect against.** It cannot stop a client from using *other* tools (for example a shell tool) that bypass this server, and it does not scan file contents. Node.js has no `openat`-style API, so a process that keeps swapping folders for links while the server works is detected after the open rather than made impossible: in that narrow race the worst case is an empty file or folder created and the write refused. Keep secrets out of the allowed folders, and give the agent only the folders it needs.

**Reporting a vulnerability.** Please report security problems privately, as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Examples

Ask your assistant, with `FS_SANDBOX_RW_DIR` pointing to a project:

- "List the files in `src` and read `README.md`." → `list_dir` and `read_file` succeed and are logged.
- "Read `.env` and tell me the database password." → refused: `Denied by policy: .env`, logged as a denial.
- "Read `../other-project/notes.txt`." → refused: outside the allowed roots.
- "Rewrite `docs/intro.md` in a friendlier tone, but show me first." → `write_file` with `dryRun: true` returns `{ "path": ".../docs/intro.md", "created": false, "bytes": 2048, "dryRun": true }`; nothing is written until you confirm.
- "That was worse, undo it." → `undo_last_write` restores the previous version.

To check the log after a session:

```bash
tail -n 3 /path/to/workspace/.fs-sandbox/audit.jsonl
```

## Comparison with the official filesystem server

The official reference server, `@modelcontextprotocol/server-filesystem`, is a good general-purpose tool with more operations (multiple-file reads, append, edit with diff, create, copy, move and delete, directory tree, search, file info) and support for MCP roots (now deprecated there). It patched CVE-2025-53109 and CVE-2025-53110 in mid-2025. fs-sandbox-mcp makes a different trade-off:

| | Official filesystem server | fs-sandbox-mcp |
|---|---|---|
| Number of tools | 18 (10 with `--read-only`) | 4 (read, list, write, undo) |
| Read-only vs read-write folders | read-only for the whole server (`--read-only`), or per directory with `--read-only-dir` | per-root `ro` / `rw` |
| Secrets denied by default | no | yes (`.git`, `.env`, keys) |
| Audit log | no | hash-chained JSONL, tamper-evident |
| Dry run | on edits | on every write |
| Undo | no | last write |
| Regression tests for the CVE classes | in its own test suite | yes, Linux and Windows junctions |

Use the official server when you need many file operations; use fs-sandbox-mcp when you want the smallest possible surface, secrets blocked and a record of everything the agent did. You can also run both, giving the official server a disposable folder and fs-sandbox-mcp the folders that matter.

## What it does not do

- **Text files only.** No binary or image reading.
- **No move, delete, search or directory tree tools.** Deletion is only possible through undo of a file the agent just created.
- **No file watching.**
- **Undo keeps the history of the current session only**, and only the last write.
- **No content scanning** for secrets inside allowed files.
- **No network access**, by design.

## Troubleshooting

- **"Set FS_SANDBOX_POLICY ... or FS_SANDBOX_RW_DIR".** Neither variable reached the server. Check the `env` block of your client configuration.
- **Every path is "outside the allowed roots".** Use paths relative to the root or absolute paths inside it; on Windows check drive letters and that the folder exists.
- **A file you expect to read is denied.** One of its path segments matches `denyGlobs` (for example a folder named `.git`). Adjust the policy file.
- **"Too large".** The file exceeds `maxFileBytes`; raise it in the policy.
- **`npx` fails or is slow.** Make sure Node.js 22.18+ is on the PATH used by the client; on Windows, some clients need `"command": "npx.cmd"`.
- **The Claude Code plugin cannot write.** The plugin confines the agent to the folder Claude Code was started in; start it in the project folder.

## FAQ

**Does it send anything over the network?** No. It runs locally over stdio and has no telemetry.

**Can I see everything the agent did?** Yes, in `.fs-sandbox/audit.jsonl`, including refused requests.

**How do I know the log was not edited?** Each line is chained to the previous one by a SHA-256 hash; the included verification reports the first broken line.

**Does it work on Windows?** Yes; the confinement tests run on Windows with junctions as well as on Linux.

**Is it a replacement for an OS sandbox or container?** No. It confines this server's file tools. For full isolation, also run the agent in a container or a separate user account.

**Is it free?** Yes, MIT-licensed open source.

## Privacy policy

fs-sandbox-mcp runs entirely on your machine. It collects no telemetry and sends nothing over the network.

- **Data collected:** none by us. The server reads and writes only files inside the folders you configure.
- **Use and storage:** the audit log (`.fs-sandbox/audit.jsonl`) and undo copies are stored locally, inside your writable folder.
- **Third-party sharing:** none. File contents reach only the AI client you connected (for example Claude), under that client's own privacy policy.
- **Retention:** local files stay until you delete them; undo history lasts for the current session.
- **Contact:** open an issue at https://github.com/cardinelabs/fs-sandbox-mcp/issues; for security problems see [SECURITY.md](SECURITY.md).

## Other Cardine Labs tools

- [Web Data Tools MCP Server for Claude & Cursor](https://apify.com/cardine-labs/web-tools-mcp): six web data tools (website to Markdown, SEO audit, tech stack, Shopify prices, RSS, jobs) with a spending cap per call.
- [Website Audit MCP](https://apify.com/cardine-labs/website-audit-mcp): accessibility, schema markup and URL checks for your assistant.
- [Dev Intel MCP](https://apify.com/cardine-labs/dev-intel-mcp): GitHub and developer-community signals.
- [Website to Markdown Crawler for RAG](https://apify.com/cardine-labs/md-crawler-rag): turn documentation sites into Markdown files your agent can then read through fs-sandbox-mcp.

License: MIT. Issues and contributions: https://github.com/cardinelabs/fs-sandbox-mcp/issues.
