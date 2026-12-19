// Path confinement. Known filesystem-server bugs come from string-prefix checks
// (/allowed_extra passing as /allowed), from validating paths before resolving symlinks,
// and from symlinks whose target does not exist yet (a "dangling" link: the OS follows it on create).
// Here: every path is resolved one component at a time with lstat/readlink, so each symlink
// (also a dangling one, a chain, or a Windows junction) is followed exactly as the OS would follow it,
// and only then compared with the roots by path components.
import { lstatSync, readlinkSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from 'node:path';

export interface Policy {
  roots: { path: string; mode: 'ro' | 'rw' }[];
  denyGlobs?: string[]; // names/segments denied anywhere, e.g. ".git", ".env", "*.pem" (matched case-insensitively)
  maxFileBytes?: number;
}

export type PolicyCode = 'OUTSIDE_ROOT' | 'DENIED' | 'READ_ONLY' | 'TOO_LARGE' | 'BAD_PATH' | 'CHANGED';

export class PolicyError extends Error {
  code: PolicyCode;
  constructor(code: PolicyCode, msg: string) { super(msg); this.code = code; }
}

/** Same limit as Linux (MAXSYMLINKS): more links than this in one lookup means a loop. */
export const MAX_SYMLINKS = 40;

const IS_WIN = process.platform === 'win32';

/** Windows path tricks that can make a name mean something else: alternate data streams
 *  (".env::$DATA"), trailing dots or spaces (".env." opens ".env"), reserved device names. */
export function windowsSegmentProblem(seg: string): string | null {
  if (seg.includes(':')) return 'alternate data stream or drive separator in a path segment';
  if (/[. ]$/.test(seg) && seg !== '.' && seg !== '..') return 'trailing dot or space';
  if (/^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i.test(seg)) return 'reserved device name';
  if (/[<>"|?*\x00-\x1f]/.test(seg)) return 'character not allowed in Windows file names';
  return null;
}

function splitSegments(p: string): { root: string; segs: string[] } {
  const { root } = parse(p);
  return { root, segs: p.slice(root.length).split(/[\\/]+/).filter(Boolean) };
}

function stripWinPrefix(t: string): string {
  // readlink on a junction can return "\\?\C:\..." (and "\\?\UNC\server\share" for network targets).
  if (t.startsWith('\\\\?\\UNC\\')) return '\\\\' + t.slice(8);
  if (t.startsWith('\\\\?\\') || t.startsWith('\\??\\')) return t.slice(4);
  return t;
}

/**
 * Returns the path the OS would actually touch for `p`, with every symlink resolved.
 * Walks the path one component at a time:
 * - an existing symlink (also a dangling one, whose target doesn't exist) is read with readlink
 *   and the walk continues from its target, up to MAX_SYMLINKS links (a loop throws BAD_PATH);
 * - the first component that does not exist ends the walk, and the remaining components are
 *   appended as plain names (nothing below a missing name can exist, so none of them is a link);
 * - a component under a regular file throws BAD_PATH.
 * The existing prefix is passed through realpath at the end, which on Windows also normalises
 * 8.3 short names and letter case.
 */
export function canonical(p: string): string {
  if (typeof p !== 'string' || p.length === 0 || p.includes('\0')) throw new PolicyError('BAD_PATH', 'Invalid path.');
  const start = splitSegments(resolve(p));
  let cur = start.root;
  const queue = [...start.segs];
  let links = 0;
  while (queue.length) {
    const seg = queue.shift()!;
    if (seg === '.') continue;
    if (seg === '..') { cur = dirname(cur); continue; }
    const next = join(cur, seg);
    let st;
    try { st = lstatSync(next); } catch (e) {
      const c = (e as NodeJS.ErrnoException).code;
      if (c === 'ENOENT') {
        // Nothing below a missing name exists. Normalise any '..' left over from a link target lexically.
        return join(realExisting(cur), resolve('/', seg, ...queue).slice(parse(resolve('/')).root.length));
      }
      if (c === 'ENOTDIR') throw new PolicyError('BAD_PATH', `Not a directory: ${cur}`);
      if (c === 'ELOOP') throw new PolicyError('BAD_PATH', 'Too many levels of symbolic links.');
      throw new PolicyError('BAD_PATH', `Cannot resolve path (${c ?? 'error'}).`);
    }
    if (st.isSymbolicLink()) {
      if (++links > MAX_SYMLINKS) throw new PolicyError('BAD_PATH', 'Too many levels of symbolic links (loop?).');
      let target: string;
      try { target = stripWinPrefix(readlinkSync(next)); } catch { throw new PolicyError('BAD_PATH', `Cannot read symbolic link: ${next}`); }
      const t = splitSegments(isAbsolute(target) ? resolve(target) : resolve(cur, target));
      cur = t.root;
      queue.unshift(...t.segs);
      continue;
    }
    if (queue.length && !st.isDirectory()) throw new PolicyError('BAD_PATH', `Not a directory: ${next}`);
    cur = next;
  }
  return realExisting(cur);
}

/** realpath of a path already resolved component by component (normalises case and 8.3 names on Windows). */
function realExisting(p: string): string {
  try { return IS_WIN ? realpathSync.native(p) : realpathSync(p); } catch { throw new PolicyError('BAD_PATH', 'Cannot resolve path.'); }
}

export function inside(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith('..' + sep) && !isAbsolute(rel));
}

function globToRe(g: string): RegExp {
  // Case-insensitive: on Windows and macOS ".ENV" opens ".env".
  return new RegExp('^' + g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/\\\\]*').replace(/\?/g, '.') + '$', 'i');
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
    if (typeof userPath !== 'string' || userPath.length === 0 || userPath.includes('\0')) throw new PolicyError('BAD_PATH', 'Invalid path.');
    if (IS_WIN) {
      for (const seg of splitSegments(resolve(userPath)).segs) {
        const why = windowsSegmentProblem(seg);
        if (why) throw new PolicyError('BAD_PATH', `Invalid path (${why}).`);
      }
    }
    const real = canonical(userPath);
    // The most specific root wins, so a read-only folder nested in a writable one stays read-only.
    const root = this.roots
      .filter((r) => inside(r.path, real))
      .sort((a, b) => b.path.length - a.path.length)[0];
    if (!root) throw new PolicyError('OUTSIDE_ROOT', `Outside the allowed roots: ${userPath}`);
    const rel = relative(root.path, real);
    for (const seg of rel.split(/[\\/]+/).filter(Boolean)) {
      if (IS_WIN) { const why = windowsSegmentProblem(seg); if (why) throw new PolicyError('BAD_PATH', `Invalid path (${why}).`); }
      if (this.deny.some((re) => re.test(seg))) throw new PolicyError('DENIED', `Denied by policy: ${seg}`);
    }
    if (need === 'write' && root.mode === 'ro') throw new PolicyError('READ_ONLY', `Read-only root: ${root.path}`);
    return real;
  }
}
