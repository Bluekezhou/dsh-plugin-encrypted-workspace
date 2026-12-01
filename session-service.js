import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { pinSessionVolume } from './session-volume.js';
import { SessionRouter, scopedJsonl } from './session-router.js';

export const name = 'encrypted-workspace-session-persistence';

export async function apply(ctx, config) {
  // Linked local bundles do not have the installation's packages in their
  // node_modules ancestry. Resolve the API from the same installation as DSH.
  const anchor = process.env.DSH_INSTALL_DIR ? join(process.env.DSH_INSTALL_DIR, 'package.json') : await realpath(process.argv[1]);
  const host = createRequire(anchor);
  const api = await import(host.resolve('@deepseek-ai/dsh-session-persistence'));
  const jsonl = await import(host.resolve('@deepseek-ai/dsh-session-persistence-jsonl'));
  const { root, ...settings } = config;
  const home = homedir(), work = join(home,'dsh-vault/work');
  const plain = await scopedJsonl(ctx,jsonl,{...settings,root});
  let secure, pin, pending, disposed = false;
  const getVault = async required => {
    if (disposed) throw new Error('session persistence is closing');
    if (secure) return secure.store;
    if (pending) { await pending; if (secure) return secure.store; if (!required) return undefined; }
    const start = async () => {
      let candidate;
      try { candidate = await pinSessionVolume({home,create:required}); }
      catch (err) {
        if (!required && (['ENOENT','EACCES','EPERM','VAULT_UNAVAILABLE'].includes(err.code))) return;
        throw err;
      }
      try { secure = await scopedJsonl(ctx,jsonl,{...settings,root:candidate.root}); pin = candidate; }
      catch (err) { await candidate.close(); throw err; }
    };
    if (!pending) pending = start().finally(()=>{pending=undefined;});
    await pending;
    return secure?.store;
  };
  const router = new SessionRouter(plain.store,getVault,work,api);
  ctx.effect(()=>async()=>{
    disposed = true;
    try { await pending; } finally {
      try { await secure?.close(); } finally {
        try { await pin?.close(); } finally { await plain.close(); }
      }
    }
  });
  class RoutedPersistence extends api.SessionPersistence {
    create(...a){return router.create(...a);}
    open(...a){return router.open(...a);}
    stat(...a){return router.stat(...a);}
    list(...a){return router.list(...a);}
    flush(...a){return router.flush();}
  }
  new RoutedPersistence(ctx);
}
