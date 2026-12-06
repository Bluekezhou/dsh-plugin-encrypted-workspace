import { execFile } from 'node:child_process';
import { constants, generateKeyPair, privateDecrypt, randomBytes } from 'node:crypto';
import { isUtf8 } from 'node:buffer';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const helper = fileURLToPath(new URL('./bin/workspace-vault-web', import.meta.url));
const keyPair = promisify(generateKeyPair);
const states = new Set(['absent', 'locked', 'mounted', 'blocked']);
const helperErrors = new Set(['INVALID_PASSWORD', 'BUSY_OR_UNSAFE', 'NO_FUSE', 'MOUNT_FAILED', 'INIT_FAILED', 'CONVERT_FAILED', 'UNMOUNT_FAILED', 'WRONG_PASSWORD', 'UNAVAILABLE']);
const failure = code => ({ ok: false, error: { code, message: code, details: {} } });
const exact = (obj, keys) => obj !== null && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(k => Object.hasOwn(obj, k));

// Never return a subprocess exception, stdout, or stderr to RPC (nor log them).
function run(action, secret) {
  const home = homedir();
  const cipher = join(home, 'dsh-vault', 'cipher'), work = join(home, 'dsh-vault', 'work');
  return new Promise(resolve => {
    const child = execFile(helper, [action], {
      cwd: '/', env: { HOME: home, PATH: '/usr/local/bin:/usr/bin:/bin', LANG: 'C.UTF-8' },
      timeout: action === 'convert' ? 0 : 120000, maxBuffer: 8192, encoding: 'utf8', windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error) {
        const code = /^vault: ([A-Z_]+)\n?$/.exec(stderr)?.[1];
        return resolve(failure(error.code === 1 && helperErrors.has(code) ? code : 'UNAVAILABLE'));
      }
      try {
        const value = JSON.parse(stdout);
        if (states.has(value.state) && typeof value.fuse === 'boolean' && value.cipher === cipher && value.work === work) {
          return resolve({ ok: true, value: { state: value.state, cipher, work, fuse: value.fuse, canConvert: value.canConvert === true,
            gated: value.gated === true, authorized: value.authorized === true } });
        }
      } catch { /* fail closed */ }
      resolve(failure('UNAVAILABLE'));
    });
    child.stdin.on('error', () => {}); // A refusing helper can close its pipe early.
    child.stdin.end(secret, () => secret?.fill(0)); // exact bytes followed by EOF
  });
}

function createVaultHandler(ctx) {
  const { connection } = ctx;
  const challenges = new Map();
  let busy = false, disposed = false;
  function consume(token) {
    const entry = challenges.get(token);
    if (entry) { clearTimeout(entry.timer); challenges.delete(token); }
    return entry;
  }
  ctx.effect(() => () => {
    disposed = true;
    for (const token of challenges.keys()) consume(token);
  });

  // A Host restart drops the volume grant. Once this Host can read the volume
  // again, encrypted sessions that lost their Workspace meanwhile go back.
  const repair = async () => {
    const sessions = ctx.get?.('encryptedWorkspaceSessions');
    if (!sessions) return 0;
    try { return (await sessions.reattachUngrouped()).attached.length; }
    catch (error) { ctx.logger?.warn(`encrypted-workspace: encrypted sessions were not returned to their workspaces: ${String(error)}`); return 0; }
  };

  // API peers can also be owners; only the authenticated browser peer is allowed.
  return async (action, payload, signal, peer) => {
    if (!peer || peer.id !== connection.browserPeer.id || peer.principal.kind !== 'owner') return failure('FORBIDDEN');
    const keyed = action === 'init' || action === 'mount' || action === 'convert' || action === 'authorize';
    if ((!keyed && action !== 'status' && action !== 'unmount') ||
        !exact(payload, keyed ? ['challenge', 'ciphertext'] : [])) return failure('INVALID_REQUEST');
    if (disposed || signal.aborted) return failure('UNAVAILABLE');
    if (busy) return failure('BUSY_OR_UNSAFE');
    busy = true;
    let secret;
    try {
      if (keyed) {
        const { challenge, ciphertext } = payload;
        if (typeof challenge !== 'string' || challenge.length !== 32 || typeof ciphertext !== 'string' ||
            ciphertext.length !== 344 || !/^[A-Za-z0-9+/]{342}==$/.test(ciphertext)) return failure('INVALID_REQUEST');
        const entry = consume(challenge);
        if (!entry || Date.now() >= entry.until) return failure('EXPIRED');
        try {
          secret = privateDecrypt({ key: entry.privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256', oaepLabel: Buffer.from(`encrypted-workspace:v1:${action}:${challenge}`) }, Buffer.from(ciphertext, 'base64'));
        } catch { return failure('INVALID_REQUEST'); }
        if (!secret.length || secret.length > 128 || !isUtf8(secret) || secret.includes(0) ||
            secret.includes(10) || secret.includes(13)) return failure('INVALID_PASSWORD');
      }
      const result = await run(action, secret);
      if (result.ok && (action === 'authorize' || action === 'mount')) result.value.reattached = await repair();
      if (!result.ok || action !== 'status') return result;
      const { publicKey, privateKey } = await keyPair('rsa', { modulusLength: 2048 });
      if (disposed || signal.aborted) return failure('UNAVAILABLE');
      const challenge = randomBytes(24).toString('base64url');
      if (challenges.size >= 16) consume(challenges.keys().next().value);
      const timer = setTimeout(() => consume(challenge), 120000).unref();
      challenges.set(challenge, { privateKey, timer, until: Date.now() + 120000 });
      return { ok: true, value: { ...result.value, challenge, publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64') } };
    } catch { return failure('UNAVAILABLE'); }
    finally { secret?.fill(0); busy = false; }
  };
}


export const inject = ['webServer', 'connection'];
export function apply(ctx) {
  const handle = createVaultHandler(ctx);
  for (const action of ['status', 'init', 'mount', 'authorize', 'unmount', 'convert']) {
    ctx.effect(() => ctx.webServer.register({ kind: 'exact', path: `/encrypted-workspace-v3/${action}`, async handler(req, res) {
      res.setHeader('cache-control', 'no-store');
      const end = status => { res.writeHead(status); res.end(); };
      const admission = ctx.connection.admit(req);
      if ('rejection' in admission) return end(admission.rejection);
      if (admission.peer.id !== ctx.connection.browserPeer.id) return end(403);
      if (req.method !== 'POST') { res.setHeader('allow', 'POST'); return end(405); }
      if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json') return end(415);
      let size = 0;
      try {
        const chunks = [];
        for await (const chunk of req) {
          if ((size += chunk.length) > 4096) return end(413);
          chunks.push(chunk);
        }
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (msg?.type !== 'client-request' || msg.method !== action || typeof msg.rpcId !== 'string' || msg.rpcId.length > 128) return end(400);
        const result = await handle(action, msg.payload, admission.peer.signal, admission.peer);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ type: 'server-response', rpcId: msg.rpcId, result }));
      } catch { if (!res.headersSent) end(400); else res.end(); }
    } }));
  }
}
