import { constants } from 'node:fs';
import { mkdir, open, readFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { createConnection } from 'node:net';

// `reason` tells the session router how to report the volume: 'no-grant' means
// mounted but not authorized for this Host (sessions exist, merely unreadable);
// 'not-mounted' means locked or not the expected mount.
const unavailable = (message, reason) => Object.assign(new Error(message), {code:'VAULT_UNAVAILABLE', reason});
// A gate socket that exists but cannot answer (crashed daemon, stale file) is no gate.
const gateDown = e => ['ECONNREFUSED','ECONNRESET','EPIPE','ENOTCONN','ETIMEDOUT'].includes(e.code) || e.message === 'gate timeout';
const flags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const decode = p => p.replace(/\\([0-7]{3})/g, (_, oct) => String.fromCharCode(parseInt(oct, 8)));
const fdPath = h => `/proc/self/fd/${h.fd}`;
async function mountId(h) {
  return /^mnt_id:\s*(\d+)$/m.exec(await readFile(`/proc/self/fdinfo/${h.fd}`, 'utf8'))?.[1];
}

export function matchesVaultMount(text, id, work, cipher, uid) {
  return text.split('\n').some(line => {
    const [before, after] = line.split(' - ');
    if (!after) return false;
    const [mid,,,root, point, options] = before.split(' ');
    const [type, source, superOptions] = after.split(' ');
    const opts = new Set(`${options},${superOptions}`.split(','));
    return mid === id && root === '/' && decode(point) === work && type === 'fuse.gocryptfs' &&
      decode(source) === cipher && opts.has('nodev') && opts.has('nosuid') && opts.has(`user_id=${uid}`) && !opts.has('allow_other');
  });
}

async function gateAllows(socketPath) {
  return new Promise((resolve, reject) => {
    const s = createConnection(socketPath), chunks = []; let len = 0;
    s.setTimeout(2000, () => s.destroy(new Error('gate timeout')));
    s.on('connect', () => s.write(JSON.stringify({op:'check',pid:process.pid}) + '\n'));
    s.on('error', reject);
    s.on('data', b => { chunks.push(b); len += b.length; if (len > 4096) s.destroy(new Error('invalid gate response')); });
    s.on('end', () => { try { const r = JSON.parse(Buffer.concat(chunks)); resolve(r.ok === true && r.allowed === true); } catch (e) { reject(e); } });
  });
}

// Use a pinned directory fd, never a pathname that can expose the ordinary
// backing directory after unmount. The backend owner MUST close this lease
// after draining its handles, before a normal unmount.
export async function pinSessionVolume({home = homedir(), create = false} = {}) {
  const work = join(home, 'dsh-vault/work'), cipher = join(home, 'dsh-vault/cipher');
  const uid = process.geteuid(); const handles = [];
  try {
    // Ask the gate before touching the mount: an unauthorized Host cannot open
    // the mount root either, and the kind of refusal must stay distinguishable.
    const name = createHash('sha256').update(work).digest('hex').slice(0,24) + '.sock';
    let granted = false, reachable = false;
    for (const base of [`/run/user/${uid}`,join(home,'.local/state')]) {
      try { granted = await gateAllows(join(base,'workspace-vault',name)); reachable = true; break; }
      catch (e) { if (e.code !== 'ENOENT' && !gateDown(e)) throw e; }
    }
    if (!reachable) throw unavailable('workspace volume is locked or not the expected mount','not-mounted');
    if (!granted) throw unavailable('workspace volume has no active grant for this process','no-grant');
    let dir = await open(work, flags); handles.push(dir);
    const id = await mountId(dir);
    if (!id || !matchesVaultMount(await readFile('/proc/self/mountinfo','utf8'), id, work, cipher, uid)) throw unavailable('workspace volume is locked or not the expected mount','not-mounted');
    for (const component of ['dsh','sessions']) {
      const path = join(fdPath(dir),component);
      if (create) try { await mkdir(path,{mode:0o700}); } catch(e) { if (e.code !== 'EEXIST') throw e; }
      dir = await open(path, flags); handles.push(dir);
      const st = await dir.stat();
      if (await mountId(dir) !== id || st.uid !== uid || (st.mode & 0o077)) throw new Error('unsafe session directory');
    }
    // JSONL fsyncs dirname(root) before publishing a new session. A bare
    // /proc/self/fd/<sessions-fd> would fsync procfs itself (EINVAL). Pin
    // the verified parent on FUSE so both dirname(root) and root are on it.
    const parent = handles.splice(handles.length - 2, 1)[0];
    return { root: join(fdPath(parent),'sessions'), close: () => parent.close() };
  } finally { for (const h of handles.reverse()) await h.close(); }
}
