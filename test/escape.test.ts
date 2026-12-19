// Escape attempts through symlinks, junctions, hard links and the server's own state files.
// Every test sets up a root "ws" and a sibling "outside" and checks that nothing is read from,
// or created/changed in, "outside".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, linkSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canonical, PolicyError, Sandbox, windowsSegmentProblem, MAX_SYMLINKS } from '../src/policy.ts';
import { AuditLog } from '../src/audit.ts';
import { FsOps } from '../src/ops.ts';

const WIN = process.platform === 'win32';
// Symlinks to files need privileges on Windows; directory escapes use junctions there.
const fileLink = (target: string, at: string) => symlinkSync(target, at, 'file');
const dirLink = (target: string, at: string) => symlinkSync(target, at, WIN ? 'junction' : 'dir');
const fileLinksWork = (() => {
  const d = mkdtempSync(join(tmpdir(), 'fsb-probe-'));
  try { symlinkSync(join(d, 'x'), join(d, 'l'), 'file'); return true; } catch { return false; }
})();
const fileTest = fileLinksWork ? test : test.skip;

function setup(denyGlobs: string[] = ['.git', '.env', '.env.*', '*.pem', '.fs-sandbox']) {
  const base = mkdtempSync(join(tmpdir(), 'fsb-esc-'));
  const ws = join(base, 'ws'); const outside = join(base, 'outside');
  mkdirSync(ws); mkdirSync(outside);
  writeFileSync(join(outside, 'secret.txt'), 'SECRET');
  writeFileSync(join(ws, 'ok.txt'), 'hello');
  const sb = new Sandbox({ roots: [{ path: ws, mode: 'rw' }], denyGlobs });
  const ops = new FsOps(sb, new AuditLog(join(base, 'state', 'audit.jsonl')), join(base, 'state', 'undo'));
  return { base, ws, outside, sb, ops };
}
const code = (fn: () => unknown) => { try { fn(); return 'NO ERROR'; } catch (e) { return e instanceof PolicyError ? e.code : String((e as Error).message); } };
const outsideFiles = (outside: string) => readdirSync(outside).sort();

// --- the reported case -------------------------------------------------------------------------

fileTest('dangling symlink to the outside: write_file is refused and nothing is created', () => {
  const { ws, outside, ops } = setup();
  fileLink(join(outside, 'new-from-link.txt'), join(ws, 'notes.txt'));
  assert.equal(code(() => ops.write(join(ws, 'notes.txt'), 'PWNED')), 'OUTSIDE_ROOT');
  assert.equal(code(() => ops.write(join(ws, 'notes.txt'), 'PWNED', true)), 'OUTSIDE_ROOT'); // dry run too
  assert.equal(existsSync(join(outside, 'new-from-link.txt')), false);
});

fileTest('dangling symlink with a relative target that climbs out', () => {
  const { ws, outside, ops } = setup();
  fileLink(join('..', 'outside', 'rel.txt'), join(ws, 'rel.txt'));
  assert.equal(code(() => ops.write(join(ws, 'rel.txt'), 'x')), 'OUTSIDE_ROOT');
  assert.equal(existsSync(join(outside, 'rel.txt')), false);
});

test('dangling directory link: writing a new file below it is refused', () => {
  const { ws, outside, ops } = setup();
  dirLink(join(outside, 'not-yet'), join(ws, 'later'));
  assert.equal(code(() => ops.write(join(ws, 'later', 'f.txt'), 'x')), 'OUTSIDE_ROOT');
  assert.equal(existsSync(join(outside, 'not-yet')), false);
});

fileTest('dangling symlink inside the root is followed to its real name and still checked by deny rules', () => {
  const { ws, ops } = setup();
  fileLink(join(ws, '.env'), join(ws, 'harmless.txt'));
  assert.equal(code(() => ops.write(join(ws, 'harmless.txt'), 'K=1')), 'DENIED');
  assert.equal(existsSync(join(ws, '.env')), false);
});

fileTest('dangling symlink to a new file inside the root is allowed and writes the target', () => {
  const { ws, ops } = setup();
  fileLink(join(ws, 'target.txt'), join(ws, 'alias.txt'));
  const r = ops.write(join(ws, 'alias.txt'), 'in');
  assert.equal(r.path, canonical(join(ws, 'target.txt')));
  assert.equal(readFileSync(join(ws, 'target.txt'), 'utf8'), 'in');
});

// --- chains and loops --------------------------------------------------------------------------

fileTest('chain of links that ends outside (existing and dangling end) is refused', () => {
  const { ws, outside, ops } = setup();
  fileLink(join(ws, 'b'), join(ws, 'a'));
  fileLink(join(ws, 'c'), join(ws, 'b'));
  fileLink(join(outside, 'end.txt'), join(ws, 'c'));
  assert.equal(code(() => ops.write(join(ws, 'a'), 'x')), 'OUTSIDE_ROOT');
  assert.equal(existsSync(join(outside, 'end.txt')), false);
  writeFileSync(join(outside, 'end.txt'), 'E');
  assert.equal(code(() => ops.read(join(ws, 'a'))), 'OUTSIDE_ROOT');
  assert.equal(code(() => ops.write(join(ws, 'a'), 'x')), 'OUTSIDE_ROOT');
  assert.equal(readFileSync(join(outside, 'end.txt'), 'utf8'), 'E');
});

test('chain that leaves the root and comes back through a directory link', () => {
  const { ws, outside, ops } = setup();
  dirLink(outside, join(ws, 'out'));
  dirLink(ws, join(outside, 'back'));
  // ws/out/back -> ws: ends inside the root, so it is allowed
  assert.equal(ops.read(join(ws, 'out', 'back', 'ok.txt')), 'hello');
  assert.equal(code(() => ops.read(join(ws, 'out', 'secret.txt'))), 'OUTSIDE_ROOT');
});

fileTest('symlink loops are refused with BAD_PATH, not a crash or a hang', () => {
  const { ws, ops } = setup();
  fileLink(join(ws, 'loop2'), join(ws, 'loop1'));
  fileLink(join(ws, 'loop1'), join(ws, 'loop2'));
  fileLink(join(ws, 'self'), join(ws, 'self'));
  assert.equal(code(() => ops.write(join(ws, 'loop1'), 'x')), 'BAD_PATH');
  assert.equal(code(() => ops.read(join(ws, 'self'))), 'BAD_PATH');
});

fileTest(`more than ${MAX_SYMLINKS} links in one lookup is refused`, () => {
  const { ws, sb } = setup();
  writeFileSync(join(ws, 'end.txt'), 'e');
  let prev = join(ws, 'end.txt');
  for (let i = 0; i < MAX_SYMLINKS + 1; i++) { const l = join(ws, `l${i}`); fileLink(prev, l); prev = l; }
  assert.equal(code(() => sb.check(prev, 'read')), 'BAD_PATH');
  assert.doesNotThrow(() => sb.check(join(ws, `l${MAX_SYMLINKS - 1}`), 'read'));
});

test('a path continuing below a regular file is refused', () => {
  const { ws, sb } = setup();
  assert.equal(code(() => sb.check(join(ws, 'ok.txt', 'x'), 'write')), 'BAD_PATH');
});

// --- existing links (regression for the 0.2.2 behaviour) ---------------------------------------

test('directory link to the outside: read, list, write and new files are refused', () => {
  const { ws, outside, ops } = setup();
  dirLink(outside, join(ws, 'linkdir'));
  assert.equal(code(() => ops.read(join(ws, 'linkdir', 'secret.txt'))), 'OUTSIDE_ROOT');
  assert.equal(code(() => ops.list(join(ws, 'linkdir'))), 'OUTSIDE_ROOT');
  assert.equal(code(() => ops.write(join(ws, 'linkdir', 'secret.txt'), 'x')), 'OUTSIDE_ROOT');
  assert.equal(code(() => ops.write(join(ws, 'linkdir', 'sub', 'new.txt'), 'x')), 'OUTSIDE_ROOT');
  assert.deepEqual(outsideFiles(outside), ['secret.txt']);
  assert.equal(readFileSync(join(outside, 'secret.txt'), 'utf8'), 'SECRET');
});

// --- hard links --------------------------------------------------------------------------------

test('hard link to a file outside: read and write are refused', (t) => {
  const { ws, outside, ops } = setup();
  try { linkSync(join(outside, 'secret.txt'), join(ws, 'hl.txt')); } catch { t.skip('hard links not supported here'); return; }
  assert.equal(code(() => ops.read(join(ws, 'hl.txt'))), 'DENIED');
  assert.equal(code(() => ops.write(join(ws, 'hl.txt'), 'x')), 'DENIED');
  assert.equal(readFileSync(join(outside, 'secret.txt'), 'utf8'), 'SECRET');
});

// --- swaps between check and use (TOCTOU) ------------------------------------------------------

fileTest('a link swapped in after the check is detected at open time', () => {
  const { ws, outside, sb, ops } = setup();
  const p = join(ws, 'swap.txt');
  writeFileSync(p, 'mine');
  // Simulate the race: the policy approves the plain file, then it is replaced by a link before the open.
  const orig = sb.check.bind(sb);
  let first = true;
  sb.check = (path: string, need: 'read' | 'write') => {
    const r = orig(path, need);
    if (first && path === p) { first = false; rmSync(p); fileLink(join(outside, 'secret.txt'), p); }
    return r;
  };
  assert.equal(code(() => ops.write(p, 'PWNED')), 'CHANGED');
  assert.equal(readFileSync(join(outside, 'secret.txt'), 'utf8'), 'SECRET');
  first = true; rmSync(p); writeFileSync(p, 'mine');
  assert.equal(code(() => ops.read(p)), 'CHANGED');
});

test('a parent folder swapped for a link after the check is detected before writing', () => {
  const { ws, outside, sb, ops } = setup();
  mkdirSync(join(ws, 'dir'));
  const p = join(ws, 'dir', 'new.txt');
  const orig = sb.check.bind(sb);
  let first = true;
  sb.check = (path: string, need: 'read' | 'write') => {
    const r = orig(path, need);
    if (first && path === p) { first = false; renameSync(join(ws, 'dir'), join(ws, 'dir-old')); dirLink(outside, join(ws, 'dir')); }
    return r;
  };
  assert.ok(['CHANGED', 'OUTSIDE_ROOT'].includes(code(() => ops.write(p, 'PWNED'))));
  assert.deepEqual(outsideFiles(outside), ['secret.txt']);
});

// --- undo --------------------------------------------------------------------------------------

fileTest('undo does not follow a link put in place of the written file', () => {
  const { ws, outside, ops } = setup();
  const p = join(ws, 'u.txt');
  ops.write(p, 'v1'); ops.write(p, 'v2');
  rmSync(p); fileLink(join(outside, 'secret.txt'), p);
  assert.equal(code(() => ops.undoLast()), 'OUTSIDE_ROOT');
  assert.equal(readFileSync(join(outside, 'secret.txt'), 'utf8'), 'SECRET');
});

test('undo of a created file removes only that file, not one put there later', () => {
  const { ws, ops } = setup();
  const p = join(ws, 'c.txt');
  ops.write(p, 'mine');
  writeFileSync(join(ws, 'other.txt'), 'someone else'); renameSync(join(ws, 'other.txt'), p);
  assert.equal(code(() => ops.undoLast()), 'CHANGED');
  assert.equal(readFileSync(p, 'utf8'), 'someone else');
});

// --- the server's own state --------------------------------------------------------------------

fileTest('a planted audit-log symlink is refused at startup (no appends outside)', () => {
  const base = mkdtempSync(join(tmpdir(), 'fsb-state-'));
  mkdirSync(join(base, 'outside')); mkdirSync(join(base, 'state'));
  fileLink(join(base, 'outside', 'bashrc'), join(base, 'state', 'audit.jsonl'));
  assert.throws(() => new AuditLog(join(base, 'state', 'audit.jsonl')), /symbolic link|link/);
  assert.equal(existsSync(join(base, 'outside', 'bashrc')), false);
});

test('a planted state folder link is refused at startup (no undo copies outside)', () => {
  const base = mkdtempSync(join(tmpdir(), 'fsb-state-'));
  const ws = join(base, 'ws'); mkdirSync(ws); mkdirSync(join(base, 'outside'));
  dirLink(join(base, 'outside'), join(ws, '.fs-sandbox'));
  assert.throws(() => new AuditLog(join(ws, '.fs-sandbox', 'audit.jsonl')), /symbolic link|junction/);
  const sb = new Sandbox({ roots: [{ path: ws, mode: 'rw' }] });
  const log = new AuditLog(join(base, 'audit.jsonl'));
  assert.throws(() => new FsOps(sb, log, join(ws, '.fs-sandbox', 'undo')), /symbolic link|junction/);
  assert.deepEqual(readdirSync(join(base, 'outside')), []);
});

// --- names ---------------------------------------------------------------------------------------

test('deny rules ignore letter case (.ENV is .env on Windows and macOS)', () => {
  const { ws, sb } = setup();
  assert.equal(code(() => sb.check(join(ws, '.ENV'), 'write')), 'DENIED');
  assert.equal(code(() => sb.check(join(ws, 'KEY.PEM'), 'read')), 'DENIED');
});

test('Windows name tricks are recognised (streams, trailing dots and spaces, device names)', () => {
  assert.ok(windowsSegmentProblem('.env::$DATA'));
  assert.ok(windowsSegmentProblem('.env:stream'));
  assert.ok(windowsSegmentProblem('.env.'));
  assert.ok(windowsSegmentProblem('.env '));
  assert.ok(windowsSegmentProblem('NUL'));
  assert.ok(windowsSegmentProblem('com1.txt'));
  assert.equal(windowsSegmentProblem('notes.txt'), null);
  assert.equal(windowsSegmentProblem('.env.example'), null);
});

test('nested read-only root inside a writable root stays read-only', () => {
  const base = mkdtempSync(join(tmpdir(), 'fsb-nest-'));
  const ws = join(base, 'ws'); const docs = join(ws, 'docs');
  mkdirSync(docs, { recursive: true });
  const sb = new Sandbox({ roots: [{ path: ws, mode: 'rw' }, { path: docs, mode: 'ro' }] });
  assert.equal(code(() => sb.check(join(docs, 'a.md'), 'write')), 'READ_ONLY');
  assert.doesNotThrow(() => sb.check(join(ws, 'a.md'), 'write'));
});

test('empty path and NUL bytes are refused', () => {
  const { sb } = setup();
  assert.equal(code(() => sb.check('', 'read')), 'BAD_PATH');
  assert.equal(code(() => sb.check('a\0b', 'read')), 'BAD_PATH');
});
