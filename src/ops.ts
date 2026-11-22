// Filesystem operations with policy checks, audit log, dry-run and undo of the last write.
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { AuditLog } from './audit.ts';
import { PolicyError, Sandbox } from './policy.ts';

export class FsOps {
  private undoStack: { path: string; backup: string | null }[] = [];
  private sb: Sandbox;
  private audit: AuditLog;
  private stateDir: string;
  constructor(sb: Sandbox, audit: AuditLog, stateDir: string) {
    this.sb = sb; this.audit = audit; this.stateDir = stateDir;
    mkdirSync(stateDir, { recursive: true });
  }

  private guard<T>(tool: string, path: string, fn: () => T): T {
    try { return fn(); } catch (e) {
      if (e instanceof PolicyError) { this.audit.write({ tool, path, outcome: 'denied', detail: e.code }); throw e; }
      this.audit.write({ tool, path, outcome: 'error', detail: String((e as Error).message).slice(0, 200) });
      throw e;
    }
  }

  read(path: string): string {
    return this.guard('read_file', path, () => {
      const real = this.sb.check(path, 'read');
      if (statSync(real).size > this.sb.maxFileBytes) throw new PolicyError('TOO_LARGE', 'File exceeds the policy size limit.');
      const text = readFileSync(real, 'utf8');
      this.audit.write({ tool: 'read_file', path: real, outcome: 'ok' });
      return text;
    });
  }

  list(path: string): string[] {
    return this.guard('list_dir', path, () => {
      const real = this.sb.check(path, 'read');
      const names = readdirSync(real);
      this.audit.write({ tool: 'list_dir', path: real, outcome: 'ok', detail: `${names.length} entries` });
      return names;
    });
  }

  write(path: string, content: string, dryRun = false): { path: string; created: boolean; bytes: number; dryRun: boolean } {
    return this.guard('write_file', path, () => {
      const real = this.sb.check(path, 'write');
      const bytes = Buffer.byteLength(content);
      if (bytes > this.sb.maxFileBytes) throw new PolicyError('TOO_LARGE', 'Content exceeds the policy size limit.');
      const existed = existsSync(real);
      if (dryRun) { this.audit.write({ tool: 'write_file', path: real, outcome: 'dry-run', detail: `${bytes} bytes` }); return { path: real, created: !existed, bytes, dryRun: true }; }
      let backup: string | null = null;
      if (existed) { backup = join(this.stateDir, `${Date.now()}-${this.undoStack.length}.bak`); copyFileSync(real, backup); }
      mkdirSync(dirname(real), { recursive: true });
      writeFileSync(real, content);
      this.undoStack.push({ path: real, backup });
      this.audit.write({ tool: 'write_file', path: real, outcome: 'ok', detail: `${bytes} bytes` });
      return { path: real, created: !existed, bytes, dryRun: false };
    });
  }

  undoLast(): { restored: string } | { removed: string } | null {
    const last = this.undoStack.pop();
    if (!last) return null;
    if (last.backup) copyFileSync(last.backup, last.path); else if (existsSync(last.path)) unlinkSync(last.path);
    this.audit.write({ tool: 'undo_last_write', path: last.path, outcome: 'ok' });
    return last.backup ? { restored: last.path } : { removed: last.path };
  }
}
