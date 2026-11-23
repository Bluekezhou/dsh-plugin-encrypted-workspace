import { constants } from 'node:fs';
import { open, readFile } from 'node:fs/promises';
import { isAbsolute } from 'node:path';

const unavailable = () => ({ status: 'unavailable', mountPoint: null, fsType: null });

// Linux escapes space, tab, newline and backslash in mountinfo path fields.
const decode = path => path.replace(/\\(040|011|012|134)/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)));

export function statusFromMountInfo(text, id) {
  for (const line of text.split('\n')) {
    if (!line.startsWith(`${id} `)) continue;
    const separator = line.indexOf(' - ');
    if (separator < 0) break;
    const mountPoint = line.slice(0, separator).split(' ')[4];
    const fsType = line.slice(separator + 3).split(' ')[0];
    if (!mountPoint?.startsWith('/') || !fsType) break;
    return { status: fsType === 'fuse.gocryptfs' ? 'gocryptfs' : 'not-detected', mountPoint: decode(mountPoint), fsType };
  }
  return unavailable();
}

export async function workspaceStatus(directory, signal) {
  if (process.platform !== 'linux' || typeof directory !== 'string' || !isAbsolute(directory)) return unavailable();
  let handle;
  try {
    // Pin the resolved directory so nested, stacked, bind and symlinked mounts
    // are identified by the kernel, not guessed by comparing path prefixes.
    handle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY);
    const info = await readFile(`/proc/self/fdinfo/${handle.fd}`, { encoding: 'utf8', signal });
    const id = /^mnt_id:\s*(\d+)$/m.exec(info)?.[1];
    if (!id) return unavailable();
    return statusFromMountInfo(await readFile('/proc/self/mountinfo', { encoding: 'utf8', signal }), id);
  } catch (error) {
    if (signal?.aborted) throw error;
    return unavailable();
  } finally {
    if (handle) await handle.close();
  }
}
