import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync, readFileSync, existsSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Sandbox, PolicyError } from '../src/policy.ts';
import { AuditLog, verifyAudit } from '../src/audit.ts';
import { FsOps } from '../src/ops.ts';

function setup() {
  const base = mkdtempSync(join(tmpdir(), 'fsb-'));
  const allowed = join(base, 'allowed'); const evil = join(base, 'allowed_extra'); const outside = join(base, 'outside');
  for (const d of [allowed, evil, outside]) mkdirSync(d);
  writeFileSync(join(allowed, 'ok.txt'), 'hello'); writeFileSync(join(evil, 'secret.txt'), 'secret'); writeFileSync(join(outside, 'x.txt'), 'x');
  return { base, allowed, evil, outside };
}
const code = (fn: () => unknown) => { try { fn(); return 'NO ERROR'; } catch (e) { return e instanceof PolicyError ? e.code : String(e); } };

test('string prefix: /allowed_extra is not inside /allowed (CVE-2025-53110 class)', () => {
  const { allowed, evil } = setup();
  const sb = new Sandbox({ roots: [{ path: allowed, mode: 'rw' }] });
  assert.equal(code(() => sb.check(join(evil, 'secret.txt'), 'read')), 'OUTSIDE_ROOT');
  assert.doesNotThrow(() => sb.check(join(allowed, 'ok.txt'), 'read'));
});

test('../ traversal is blocked', () => {
  const { allowed, outside } = setup();
  const sb = new Sandbox({ roots: [{ path: allowed, mode: 'rw' }] });
  assert.equal(code(() => sb.check(join(allowed, '..', 'outside', 'x.txt'), 'read')), 'OUTSIDE_ROOT');
});

test('symlink to the outside is blocked for reads and writes, also for new files (CVE-2025-53109 class)', () => {
  const { allowed, outside } = setup();
  symlinkSync(outside, join(allowed, 'link'), process.platform === 'win32' ? 'junction' : 'dir'); // on Windows symlinks need privileges: a junction is the equivalent escape
  const sb = new Sandbox({ roots: [{ path: allowed, mode: 'rw' }] });
  assert.equal(code(() => sb.check(join(allowed, 'link', 'x.txt'), 'read')), 'OUTSIDE_ROOT');
  assert.equal(code(() => sb.check(join(allowed, 'link', 'nuovo.txt'), 'write')), 'OUTSIDE_ROOT');
});

test('read-only roots and denyGlobs', () => {
  const { allowed } = setup();
  writeFileSync(join(allowed, '.env'), 'K=1');
  const sb = new Sandbox({ roots: [{ path: allowed, mode: 'ro' }], denyGlobs: ['.env', '*.pem'] });
  assert.equal(code(() => sb.check(join(allowed, 'ok.txt'), 'write')), 'READ_ONLY');
  assert.equal(code(() => sb.check(join(allowed, '.env'), 'read')), 'DENIED');
});

test('write, dry-run, undo, and undo removes a newly created file', () => {
  const { base, allowed } = setup();
  const log = join(base, 'audit.jsonl');
  const ops = new FsOps(new Sandbox({ roots: [{ path: allowed, mode: 'rw' }] }), new AuditLog(log), join(base, 'state'));
  const dry = ops.write(join(allowed, 'ok.txt'), 'NEW', true);
  assert.equal(dry.dryRun, true); assert.equal(readFileSync(join(allowed, 'ok.txt'), 'utf8'), 'hello');
  ops.write(join(allowed, 'ok.txt'), 'NEW');
  assert.equal(readFileSync(join(allowed, 'ok.txt'), 'utf8'), 'NEW');
  ops.undoLast();
  assert.equal(readFileSync(join(allowed, 'ok.txt'), 'utf8'), 'hello');
  ops.write(join(allowed, 'sub', 'creato.txt'), 'x');
  ops.undoLast();
  assert.equal(existsSync(join(allowed, 'sub', 'creato.txt')), false);
  assert.equal(ops.undoLast(), null);
});

test('audit log: intact chain, then tampering detected', () => {
  const { base, allowed } = setup();
  const log = join(base, 'audit.jsonl');
  const ops = new FsOps(new Sandbox({ roots: [{ path: allowed, mode: 'rw' }] }), new AuditLog(log), join(base, 'state'));
  ops.read(join(allowed, 'ok.txt'));
  assert.throws(() => ops.read(join(base, 'outside', 'x.txt')));
  ops.write(join(allowed, 'a.txt'), 'a');
  assert.equal(verifyAudit(log), null);
  const lines = readFileSync(log, 'utf8').split('\n').filter(Boolean);
  lines[1] = lines[1].replace('denied', 'ok');
  writeFileSync(log, lines.join('\n') + '\n');
  assert.equal(verifyAudit(log), 2);
  appendFileSync(log, '');
});
