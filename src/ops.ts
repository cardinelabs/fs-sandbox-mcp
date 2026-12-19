// Filesystem operations with policy checks, audit log, dry-run and undo of the last write.
// Every operation: policy check on the canonical path, open without following a final symlink,
// then verify that the open file is still the approved path (no link swapped in, no hard link).
import { closeSync, constants, fstatSync, ftruncateSync, mkdirSync, readdirSync, readSync, unlinkSync, writeSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { AuditLog } from './audit.ts';
import { canonical, PolicyError, Sandbox } from './policy.ts';
import { createExclusive, ensurePlainDir, fdMatchesPath, lstatOrNull, openNoFollow } from './safefs.ts';

type UndoEntry = { path: string; backup: string | null; dev: number; ino: number };

const changed = () => new PolicyError('CHANGED', 'The path changed while it was being opened (symbolic link or junction swapped in). Refused.');
const hardLinked = () => new PolicyError('DENIED', 'The file has more than one hard link, so it may also live outside the allowed roots. Refused.');

function readAll(fd: number, limit: number): Buffer {
  const chunks: Buffer[] = [];
  let total = 0;
  for (;;) {
    const buf = Buffer.alloc(Math.min(64 * 1024, limit + 1 - total));
    if (buf.length === 0) break;
    const n = readSync(fd, buf, 0, buf.length, total);
    if (n === 0) break;
    chunks.push(buf.subarray(0, n)); total += n;
  }
  return Buffer.concat(chunks, total);
}

function writeAll(fd: number, data: Buffer): void {
  ftruncateSync(fd, 0);
  let off = 0;
  while (off < data.length) off += writeSync(fd, data, off, data.length - off, off);
}

export class FsOps {
  private undoStack: UndoEntry[] = [];
  private sb: Sandbox;
  private audit: AuditLog;
  private stateDir: string;
  constructor(sb: Sandbox, audit: AuditLog, stateDir: string) {
    this.sb = sb; this.audit = audit; this.stateDir = stateDir;
    ensurePlainDir(dirname(stateDir));
    ensurePlainDir(stateDir);
  }

  private guard<T>(tool: string, path: string, fn: () => T): T {
    try { return fn(); } catch (e) {
      if (e instanceof PolicyError) { this.audit.write({ tool, path, outcome: 'denied', detail: e.code }); throw e; }
      this.audit.write({ tool, path, outcome: 'error', detail: String((e as Error).message).slice(0, 200) });
      throw e;
    }
  }

  /** Opens an approved path and checks the fd is that path, a regular file with a single link. */
  private openChecked(real: string, flags: number, mode?: number): number {
    const fd = openNoFollow(real, flags, mode);
    if (fd === 'LINK') throw changed();
    try {
      if (!fdMatchesPath(fd, real)) throw changed();
      if (fstatSync(fd).nlink > 1) throw hardLinked();
    } catch (e) { closeSync(fd); throw e; }
    return fd;
  }

  read(path: string): string {
    return this.guard('read_file', path, () => {
      const real = this.sb.check(path, 'read');
      const fd = this.openChecked(real, constants.O_RDONLY);
      try {
        if (fstatSync(fd).size > this.sb.maxFileBytes) throw new PolicyError('TOO_LARGE', 'File exceeds the policy size limit.');
        const data = readAll(fd, this.sb.maxFileBytes);
        if (data.length > this.sb.maxFileBytes) throw new PolicyError('TOO_LARGE', 'File exceeds the policy size limit.');
        this.audit.write({ tool: 'read_file', path: real, outcome: 'ok' });
        return data.toString('utf8');
      } finally { closeSync(fd); }
    });
  }

  list(path: string): string[] {
    return this.guard('list_dir', path, () => {
      const real = this.sb.check(path, 'read');
      const names = readdirSync(real);
      const st = lstatOrNull(real);
      if (!st || st.isSymbolicLink() || canonical(real) !== real) throw changed();
      this.audit.write({ tool: 'list_dir', path: real, outcome: 'ok', detail: `${names.length} entries` });
      return names;
    });
  }

  write(path: string, content: string, dryRun = false): { path: string; created: boolean; bytes: number; dryRun: boolean } {
    return this.guard('write_file', path, () => {
      const real = this.sb.check(path, 'write');
      const data = Buffer.from(content, 'utf8');
      if (data.length > this.sb.maxFileBytes) throw new PolicyError('TOO_LARGE', 'Content exceeds the policy size limit.');
      const pre = lstatOrNull(real);
      if (pre && pre.isSymbolicLink()) throw changed();
      if (pre && !pre.isFile()) throw new PolicyError('BAD_PATH', 'Not a regular file.');
      if (pre && pre.nlink > 1) throw hardLinked();
      if (dryRun) { this.audit.write({ tool: 'write_file', path: real, outcome: 'dry-run', detail: `${data.length} bytes` }); return { path: real, created: !pre, bytes: data.length, dryRun: true }; }

      const dir = dirname(real);
      mkdirSync(dir, { recursive: true });
      if (this.sb.check(dir, 'write') !== dir) throw changed(); // a folder on the way was swapped for a link

      // Create exclusively if new (O_EXCL refuses any existing name, a dangling symlink included).
      let fd: number; let created: boolean;
      if (!pre) {
        try { fd = createExclusive(real); created = true; } catch (e) {
          if ((e as NodeJS.ErrnoException).code === 'EEXIST') throw changed();
          if (e instanceof Error && !(e as NodeJS.ErrnoException).code) throw changed();
          throw e;
        }
      } else { fd = this.openChecked(real, constants.O_RDWR); created = false; }
      try {
        if (this.sb.check(real, 'write') !== real) throw changed();
        let backup: string | null = null;
        if (!created) {
          backup = join(this.stateDir, `${Date.now()}-${randomUUID()}.bak`);
          const old = readAll(fd, Number.MAX_SAFE_INTEGER);
          const bfd = createExclusive(backup);
          try { writeAll(bfd, old); } finally { closeSync(bfd); }
        }
        writeAll(fd, data);
        const st = fstatSync(fd);
        this.undoStack.push({ path: real, backup, dev: st.dev, ino: st.ino });
      } catch (e) {
        if (created && fdMatchesPath(fd, real)) { try { unlinkSync(real); } catch { /* best effort */ } }
        throw e;
      } finally { closeSync(fd); }
      this.audit.write({ tool: 'write_file', path: real, outcome: 'ok', detail: `${data.length} bytes` });
      return { path: real, created, bytes: data.length, dryRun: false };
    });
  }

  undoLast(): { restored: string } | { removed: string } | null {
    const last = this.undoStack.pop();
    if (!last) return null;
    return this.guard('undo_last_write', last.path, () => {
      // Re-check: the path must still be allowed and still resolve to itself.
      if (this.sb.check(last.path, 'write') !== last.path) throw changed();
      if (last.backup) {
        const bfd = this.openChecked(last.backup, constants.O_RDONLY);
        let old: Buffer;
        try { old = readAll(bfd, Number.MAX_SAFE_INTEGER); } finally { closeSync(bfd); }
        const fd = this.openChecked(last.path, constants.O_RDWR);
        try { writeAll(fd, old); } finally { closeSync(fd); }
        this.audit.write({ tool: 'undo_last_write', path: last.path, outcome: 'ok' });
        return { restored: last.path };
      }
      const st = lstatOrNull(last.path);
      if (st) {
        // Only remove the very file this server created, never something put there afterwards.
        if (st.isSymbolicLink() || !st.isFile() || st.dev !== last.dev || st.ino !== last.ino) throw changed();
        unlinkSync(last.path);
      }
      this.audit.write({ tool: 'undo_last_write', path: last.path, outcome: 'ok' });
      return { removed: last.path };
    });
  }
}
