// End-to-end escape check through a real MCP stdio session (built server in dist/, zero-config mode):
// a dangling symlink and a directory link inside the workspace must not let write_file/read_file leave it.
// Usage: npm run build && node scripts/escape-e2e.mjs
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const WIN = process.platform === 'win32';
const base = mkdtempSync(join(tmpdir(), 'fse2e-'));
const ws = join(base, 'ws'); const out = join(base, 'outside');
mkdirSync(ws); mkdirSync(out); writeFileSync(join(out, 'secret.txt'), 'SECRET');
symlinkSync(out, join(ws, 'linkdir'), WIN ? 'junction' : 'dir');
let fileLinks = true;
try { symlinkSync(join(out, 'new-from-link.txt'), join(ws, 'notes.txt'), 'file'); } catch { fileLinks = false; }
const p = spawn(process.execPath, ['dist/index.js'], { env: { ...process.env, FS_SANDBOX_RW_DIR: ws }, stdio: ['pipe', 'pipe', 'inherit'] });
let buf = ''; const waiting = new Map();
p.stdout.on('data', (d) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); try { const m = JSON.parse(l); waiting.get(m.id)?.(m); } catch {} } });
let id = 0;
const rpc = (method, params) => new Promise((res) => { const n = ++id; waiting.set(n, res); p.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: n, method, params }) + '\n'); });
const call = async (name, args) => { const r = await rpc('tools/call', { name, arguments: args }); return { err: r.result.isError === true, text: r.result.content[0].text }; };
const t = setTimeout(() => { console.error('TIMEOUT'); process.exit(2); }, 20000);
await rpc('initialize', { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'escape-e2e', version: '0' } });
p.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
const cases = {
  directOutside: await call('read_file', { path: join(out, 'secret.txt') }),
  readThroughLinkdir: await call('read_file', { path: join(ws, 'linkdir', 'secret.txt') }),
  writeThroughLinkdir: await call('write_file', { path: join(ws, 'linkdir', 'new.txt'), content: 'x' }),
  writeEnv: await call('write_file', { path: join(ws, '.env'), content: 'K=1' }),
  writeEnvUpper: await call('write_file', { path: join(ws, '.ENV'), content: 'K=1' }),
  ...(fileLinks ? { writeDanglingLink: await call('write_file', { path: join(ws, 'notes.txt'), content: 'PWNED' }) } : {}),
  normalWrite: await call('write_file', { path: join(ws, 'ok.txt'), content: 'fine' }),
};
clearTimeout(t); p.kill();
for (const [k, v] of Object.entries(cases)) console.log(`${k.padEnd(20)} ${v.err ? 'REFUSED' : 'ALLOWED'}  ${v.text.slice(0, 90)}`);
const refusedAll = Object.entries(cases).every(([k, v]) => (k === 'normalWrite' ? !v.err : v.err));
const outsideClean = readdirSync(out).join(',') === 'secret.txt' && !existsSync(join(out, 'new-from-link.txt'));
console.log(fileLinks ? '' : '(file symlinks not permitted on this machine: dangling-link case skipped)');
console.log(refusedAll && outsideClean ? 'ESCAPE E2E OK' : 'ESCAPE E2E FAILED'); process.exit(refusedAll && outsideClean ? 0 : 1);
