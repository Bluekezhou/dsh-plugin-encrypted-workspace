import { realpath } from 'node:fs/promises';
import { isAbsolute, relative, sep } from 'node:path';

function inside(root, candidate) {
  const suffix = relative(root, candidate);
  return suffix === '' || (!isAbsolute(suffix) && suffix !== '..' && !suffix.startsWith('..' + sep));
}

/** Classify the immutable cwd supplied at Session creation, never a later tool cwd.
 * Keep lexical paths inside a locked volume protected; resolve aliases for other
 * paths. An unresolvable origin is an error, not permission to store in plaintext.
 */
export async function isVaultSessionOrigin(cwd, mountpoint) {
  if (cwd === undefined) return false;
  if (typeof cwd !== 'string' || !isAbsolute(cwd) || !isAbsolute(mountpoint)) {
    throw new Error('Session origin and vault mountpoint must be absolute paths');
  }
  if (inside(mountpoint, cwd)) return true;
  return inside(mountpoint, await realpath(cwd));
}
