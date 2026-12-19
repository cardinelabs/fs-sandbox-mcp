// Hash-chained JSONL audit log: each line stores the hash of the previous one, so edits or deletions are detectable.
import { closeSync, constants, fstatSync, readFileSync, writeSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname } from 'node:path';
import { ensurePlainDir, fdMatchesPath, openNoFollow } from './safefs.ts';

export interface AuditEntry { ts: string; tool: string; path?: string; outcome: 'ok' | 'denied' | 'dry-run' | 'error'; detail?: string }

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export class AuditLog {
  private last = '0'.repeat(64);
  private fd: number;
  constructor(file: string) {
    // The log usually lives inside the writable root (.fs-sandbox/audit.jsonl). A planted symlink there
    // (e.g. in a cloned repository) must not turn our appends into writes to a file outside the sandbox.
    ensurePlainDir(dirname(file));
    const fd = openNoFollow(file, constants.O_RDWR | constants.O_APPEND | constants.O_CREAT, 0o600);
    if (fd === 'LINK') throw new Error(`Refusing to use audit log ${file}: it is a symbolic link.`);
    if (!fdMatchesPath(fd, file) || fstatSync(fd).nlink > 1) {
      closeSync(fd);
      throw new Error(`Refusing to use audit log ${file}: it is a link or not a regular file.`);
    }
    this.fd = fd;
    const lines = readFileSync(fd, 'utf8').split('\n').filter(Boolean);
    if (lines.length) {
      try { this.last = JSON.parse(lines[lines.length - 1]).hash ?? this.last; } catch { /* a broken last line shows up in verifyAudit */ }
    }
  }
  write(e: Omit<AuditEntry, 'ts'>): void {
    const body = { ts: new Date().toISOString(), ...e, prev: this.last };
    const hash = sha(JSON.stringify(body));
    writeSync(this.fd, JSON.stringify({ ...body, hash }) + '\n');
    this.last = hash;
  }
  close(): void { closeSync(this.fd); }
}

/** Verifies the chain. Returns the first tampered line (1-based), or null if intact. */
export function verifyAudit(file: string): number | null {
  let prev = '0'.repeat(64);
  const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
  for (let i = 0; i < lines.length; i++) {
    let obj: Record<string, unknown>;
    try { obj = JSON.parse(lines[i]); } catch { return i + 1; }
    const { hash, ...body } = obj as { hash: string } & Record<string, unknown>;
    if (body.prev !== prev || sha(JSON.stringify(body)) !== hash) return i + 1;
    prev = hash;
  }
  return null;
}
