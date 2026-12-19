// Low-level file access that never follows a symlink at the last step and checks, after opening,
// that the open file is the one the policy approved. This narrows the check-then-use (TOCTOU) window:
// a link swapped in between the policy check and the open is detected instead of followed.
import { closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, type Stats } from 'node:fs';
import { dirname } from 'node:path';

/** O_NOFOLLOW where the platform has it (Linux, macOS). On Windows it is 0 and the post-open check does the work. */
export const O_NOFOLLOW: number = constants.O_NOFOLLOW ?? 0;

export function lstatOrNull(p: string): Stats | null {
  try { return lstatSync(p); } catch (e) {
    const c = (e as NodeJS.ErrnoException).code;
    if (c === 'ENOENT' || c === 'ENOTDIR') return null;
    throw e;
  }
}

export function sameFile(a: Stats, b: Stats): boolean {
  return a.dev === b.dev && a.ino === b.ino;
}

/** Opens `p` without following a symlink in the last component. Returns the fd; ELOOP/EMLINK (a link) is reported as 'LINK'. */
export function openNoFollow(p: string, flags: number, mode = 0o666): number | 'LINK' {
  try { return openSync(p, flags | O_NOFOLLOW, mode); } catch (e) {
    const c = (e as NodeJS.ErrnoException).code;
    if (c === 'ELOOP' || c === 'EMLINK') return 'LINK';
    throw e;
  }
}

/** True if the open fd is a regular file that is still reachable at `p` with no link in the last component. */
export function fdMatchesPath(fd: number, p: string): boolean {
  const f = fstatSync(fd);
  const l = lstatOrNull(p);
  return !!l && !l.isSymbolicLink() && l.isFile() && f.isFile() && sameFile(f, l);
}

/**
 * Makes sure `dir` is a real directory and not a symlink or junction, creating it if missing.
 * Used for the server's own state (audit log, undo copies), which lives inside the writable root by default:
 * a pre-planted ".fs-sandbox" link (for example in a cloned repository) must not redirect our own writes.
 */
export function ensurePlainDir(dir: string): void {
  let st = lstatOrNull(dir);
  if (!st) {
    mkdirSync(dirname(dir), { recursive: true });
    try { mkdirSync(dir, { mode: 0o700 }); } catch (e) { if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e; }
    st = lstatSync(dir);
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Refusing to use ${dir} for fs-sandbox state: it is a symbolic link, a junction or not a directory.`);
  }
}

/** Creates a new private file that must not exist yet (O_EXCL also refuses a dangling symlink). */
export function createExclusive(p: string): number {
  const fd = openSync(p, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW, 0o600);
  if (!fdMatchesPath(fd, p)) { closeSync(fd); throw new Error(`State file ${p} changed while being created.`); }
  return fd;
}
