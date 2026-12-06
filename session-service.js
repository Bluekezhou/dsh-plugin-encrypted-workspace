import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { realpath } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pinSessionVolume } from './session-volume.js';
import { SessionRouter, scopedJsonl } from './session-router.js';
import { VaultIndex } from './vault-index.js';
import { retainVaultMembers } from './workspace-membership.js';
import { reattachUngrouped } from './workspace-repair.js';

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
  // Headers of the encrypted store, readable while the volume is not. Kept next
  // to the plain root, outside the tree the JSONL backend scans.
  const index = new VaultIndex(join(dirname(resolve(root)),'encrypted-workspace','vault-index.json'));
  index.onError = error => ctx.logger?.warn(`encrypted-workspace: vault index: ${String(error)}`);
  await index.load();
  let secure, pin, pending, disposed = false, registry;
  // Why getVault supplied nothing last time; read by the router through state().
  let vaultState = 'absent';
  const getVault = async required => {
    if (disposed) throw new Error('session persistence is closing');
    if (secure) return secure.store;
    if (pending) { await pending; if (secure) return secure.store; if (!required) return undefined; }
    const start = async () => {
      vaultState = 'absent';
      let candidate;
      try { candidate = await pinSessionVolume({home,create:required}); }
      catch (err) {
        if (!required && ['ENOENT','EACCES','EPERM','VAULT_UNAVAILABLE'].includes(err.code)) {
          // 'locked': mounted, this Host holds no grant. 'absent': not mounted or not the expected volume.
          vaultState = err.reason === 'no-grant' ? 'locked' : 'absent'; return;
        }
        throw err;
      }
      try { secure = await scopedJsonl(ctx,jsonl,{...settings,root:candidate.root}); pin = candidate; vaultState = 'open'; }
      catch (err) { await candidate.close(); throw err; }
    };
    if (!pending) pending = start().finally(()=>{pending=undefined;});
    await pending;
    return secure?.store;
  };
  const router = new SessionRouter(plain.store,getVault,work,api,{ index, state: () => vaultState });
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

  // Host facilities for the volume panel. After a DSH restart the Host has lost
  // the grant, and before this release the registry pruned the then-unreadable
  // encrypted sessions from their Workspaces; once the Host can read them again,
  // put every unaccounted one back.
  ctx.provide('encryptedWorkspaceSessions', {
    async reattachUngrouped() {
      if (!registry) return { attached: [], skipped: [], reason: 'workspace registry is unavailable' };
      return reattachUngrouped({ registry, vault: await getVault(true), stat: id => router.stat(id), log: ctx.logger });
    },
  });
  // The registry starts after this persistence; vouch for encrypted sessions as
  // soon as it exists, so a locked volume never prunes them again.
  ctx.inject(['workspaceRegistry'], scope => {
    registry = scope.workspaceRegistry;
    scope.effect(() => {
      const restore = retainVaultMembers(registry, index);
      if (!restore) scope.logger?.warn('encrypted-workspace: workspace registry exposes no candidateMatches hook; encrypted sessions may be hidden while the volume is locked');
      return restore ?? (() => {});
    });
  });
}
