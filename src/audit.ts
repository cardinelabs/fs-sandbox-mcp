// Hash-chained JSONL audit log: each line stores the hash of the previous one, so edits or deletions are detectable.
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

export interface AuditEntry { ts: string; tool: string; path?: string; outcome: 'ok' | 'denied' | 'dry-run' | 'error'; detail?: string }

const sha = (s: string) => createHash('sha256').update(s).digest('hex');

export class AuditLog {
  private last = '0'.repeat(64);
  private file: string;
  constructor(file: string) {
    this.file = file;
    if (existsSync(file)) {
      const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
      if (lines.length) this.last = JSON.parse(lines[lines.length - 1]).hash;
    }
  }
  write(e: Omit<AuditEntry, 'ts'>): void {
    const body = { ts: new Date().toISOString(), ...e, prev: this.last };
    const hash = sha(JSON.stringify(body));
    appendFileSync(this.file, JSON.stringify({ ...body, hash }) + '\n');
    this.last = hash;
  }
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
