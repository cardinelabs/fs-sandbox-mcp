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
const policyFile = process.env.FS_SANDBOX_POLICY;
if (!policyFile) { console.error('Set FS_SANDBOX_POLICY to the path of your JSON policy file.'); process.exit(1); }
const policy = JSON.parse(readFileSync(policyFile, 'utf8')) as Policy & { auditFile?: string; stateDir?: string };
const stateDir = policy.stateDir ?? join(process.cwd(), '.fs-sandbox');
const ops = new FsOps(new Sandbox(policy), new AuditLog(policy.auditFile ?? join(stateDir, 'audit.jsonl')), join(stateDir, 'undo'));

const server = new McpServer({ name: 'fs-sandbox-mcp', version: '0.1.1' });
type Result = { content: { type: 'text'; text: string }[]; isError?: boolean };
const ok = (text: string): Result => ({ content: [{ type: 'text', text }] });
const fail = (e: unknown): Result => ({ content: [{ type: 'text', text: e instanceof PolicyError ? `[${e.code}] ${e.message}` : `Error: ${(e as Error).message}` }], isError: true });

server.tool('read_file', 'Read a text file inside the roots allowed by the policy', { path: z.string() },
  async ({ path }) => { try { return ok(ops.read(path)); } catch (e) { return fail(e); } });

server.tool('list_dir', 'List a directory inside the allowed roots', { path: z.string() },
  async ({ path }) => { try { return ok(ops.list(path).join('\n')); } catch (e) { return fail(e); } });

server.tool('write_file', 'Write a file. With dryRun=true nothing is written and the result shows what would happen. Undo the last write with undo_last_write',
  { path: z.string(), content: z.string(), dryRun: z.boolean().default(false) },
  async ({ path, content, dryRun }) => { try { return ok(JSON.stringify(ops.write(path, content, dryRun))); } catch (e) { return fail(e); } });

server.tool('undo_last_write', 'Undo the last write (restores the previous file or removes the created one)', {},
  async () => { try { const r = ops.undoLast(); return ok(r ? JSON.stringify(r) : 'Nothing to undo.'); } catch (e) { return fail(e); } });

await server.connect(new StdioServerTransport());
