// Path confinement. Known filesystem-server bugs come from string-prefix checks
// (/allowed_extra passing as /allowed) and from validating paths before resolving symlinks.
// Here: paths are canonicalized with realpath, compared by components, symlinks resolved even for files that don't exist yet.
import { existsSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

export interface Policy {
  roots: { path: string; mode: 'ro' | 'rw' }[];
  denyGlobs?: string[]; // names/segments denied anywhere, e.g. ".git", ".env", "*.pem"
  maxFileBytes?: number;
}

export class PolicyError extends Error {
  code: 'OUTSIDE_ROOT' | 'DENIED' | 'READ_ONLY' | 'TOO_LARGE' | 'BAD_PATH';
  constructor(code: 'OUTSIDE_ROOT' | 'DENIED' | 'READ_ONLY' | 'TOO_LARGE' | 'BAD_PATH', msg: string) { super(msg); this.code = code; }
}

/** Resolves symlinks; for a path that doesn't exist yet, resolves its nearest existing ancestor. */
export function canonical(p: string): string {
  const abs = resolve(p);
  const tail: string[] = [];
  let cur = abs;
  while (!existsSync(cur)) {
    const parent = dirname(cur);
    if (parent === cur) break;
    tail.unshift(cur.slice(parent.length + (parent.endsWith(sep) ? 0 : 1)));
    cur = parent;
  }
  const base = realpathSync(cur);
  return tail.length ? join(base, ...tail) : base;
}

function inside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === '' || (!rel.startsWith('..' + sep) && rel !== '..' && !isAbsolute(rel));
}

function globToRe(g: string): RegExp {
  return new RegExp('^' + g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/\\\\]*').replace(/\?/g, '.') + '$');
}

export class Sandbox {
  private roots: { path: string; mode: 'ro' | 'rw' }[];
  private deny: RegExp[];
  readonly maxFileBytes: number;
  constructor(policy: Policy) {
    if (!policy.roots.length) throw new Error('The policy must define at least one root.');
    this.roots = policy.roots.map((r) => ({ path: canonical(r.path), mode: r.mode }));
    this.deny = (policy.denyGlobs ?? []).map(globToRe);
    this.maxFileBytes = policy.maxFileBytes ?? 1_000_000;
  }

  /** Returns the canonical path if allowed for that mode, otherwise throws PolicyError. */
  check(userPath: string, need: 'read' | 'write'): string {
    if (typeof userPath !== 'string' || userPath.includes('\0')) throw new PolicyError('BAD_PATH', 'Invalid path.');
    const real = canonical(userPath);
    const root = this.roots.find((r) => inside(r.path, real));
    if (!root) throw new PolicyError('OUTSIDE_ROOT', `Outside the allowed roots: ${userPath}`);
    const rel = relative(root.path, real);
    for (const seg of rel.split(sep).filter(Boolean)) {
      if (this.deny.some((re) => re.test(seg))) throw new PolicyError('DENIED', `Denied by policy: ${seg}`);
    }
    if (need === 'write' && root.mode === 'ro') throw new PolicyError('READ_ONLY', `Read-only root: ${root.path}`);
    return real;
  }
}
