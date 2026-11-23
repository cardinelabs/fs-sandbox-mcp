#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { AuditLog } from './audit.ts';
import { FsOps } from './ops.ts';
import { Policy, PolicyError, Sandbox } from './policy.ts';

// Usage: FS_SANDBOX_POLICY=policy.json fs-sandbox-mcp   (format: see README, example in policy.example.json)
// Or, without a policy file: FS_SANDBOX_RW_DIR=/path/to/workspace [FS_SANDBOX_RO_DIR=/path/to/docs] fs-sandbox-mcp
const policyFile = process.env.FS_SANDBOX_POLICY;
// Empty or unexpanded placeholders (e.g. "${user_config.ro_dir}") count as not set.
const envDir = (v?: string) => (v && v.trim() && !v.includes('${') ? v : undefined);
const rwDir = envDir(process.env.FS_SANDBOX_RW_DIR);
const roDir = envDir(process.env.FS_SANDBOX_RO_DIR);
if (!policyFile && !rwDir) { console.error('Set FS_SANDBOX_POLICY to a JSON policy file, or FS_SANDBOX_RW_DIR to a writable folder.'); process.exit(1); }
const policy = (policyFile
  ? JSON.parse(readFileSync(policyFile, 'utf8'))
  : {
      roots: [{ path: rwDir!, mode: 'rw' }, ...(roDir ? [{ path: roDir, mode: 'ro' }] : [])],
      denyGlobs: ['.git', '.env', '.env.*', '*.pem', '*.key', 'id_rsa*', '.fs-sandbox'],
      maxFileBytes: 1_000_000,
      stateDir: join(rwDir!, '.fs-sandbox'),
    }) as Policy & { auditFile?: string; stateDir?: string };
const stateDir = policy.stateDir ?? join(process.cwd(), '.fs-sandbox');
const ops = new FsOps(new Sandbox(policy), new AuditLog(policy.auditFile ?? join(stateDir, 'audit.jsonl')), join(stateDir, 'undo'));

const server = new McpServer({ name: 'fs-sandbox-mcp', version: '0.2.0' });
type Result = { content: { type: 'text'; text: string }[]; isError?: boolean };
const ok = (text: string): Result => ({ content: [{ type: 'text', text }] });
const fail = (e: unknown): Result => ({ content: [{ type: 'text', text: e instanceof PolicyError ? `[${e.code}] ${e.message}` : `Error: ${(e as Error).message}` }], isError: true });

server.tool('read_file', 'Read a text file inside the roots allowed by the policy', { path: z.string() }, { title: 'Read file', readOnlyHint: true, openWorldHint: false },
  async ({ path }) => { try { return ok(ops.read(path)); } catch (e) { return fail(e); } });

server.tool('list_dir', 'List a directory inside the allowed roots', { path: z.string() }, { title: 'List directory', readOnlyHint: true, openWorldHint: false },
  async ({ path }) => { try { return ok(ops.list(path).join('\n')); } catch (e) { return fail(e); } });

server.tool('write_file', 'Write a file. With dryRun=true nothing is written and the result shows what would happen. Undo the last write with undo_last_write',
  { path: z.string(), content: z.string(), dryRun: z.boolean().default(false) }, { title: 'Write file', readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
  async ({ path, content, dryRun }) => { try { return ok(JSON.stringify(ops.write(path, content, dryRun))); } catch (e) { return fail(e); } });

server.tool('undo_last_write', 'Undo the last write (restores the previous file or removes the created one)', { title: 'Undo last write', readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
  async () => { try { const r = ops.undoLast(); return ok(r ? JSON.stringify(r) : 'Nothing to undo.'); } catch (e) { return fail(e); } });

await server.connect(new StdioServerTransport());
