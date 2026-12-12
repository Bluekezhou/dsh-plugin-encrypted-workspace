import { isVaultSessionOrigin } from './session-origin.js';

// Isolate only the persistence service key; the official tracker still receives
// the host's session/event stream and drains writes on scope disposal.
export async function scopedJsonl(ctx, module, config) {
  const scope = ctx.isolate('sessionPersistence');
  const fiber = scope.plugin(module,config);
  try { await fiber.await(); const store = scope.reflect.get('sessionPersistence');
    if (!store) throw new Error('JSONL service did not start');
    return {store, close: () => fiber.dispose()};
  } catch (e) { await fiber.dispose(); throw e; }
}

/** A stored session is readable only through the encrypted volume, which is mounted but not granted to this Host. */
export class EncryptedSessionStoreLockedError extends Error {
  constructor(id) {
    super(`session "${id}" is stored in the encrypted workspace, which is mounted but not authorized for this DSH process; `
      + 'authorize it in Settings → 加密工作区 (Encrypted workspace) and retry');
    this.name = 'EncryptedSessionStoreLockedError'; this.code = 'VAULT_LOCKED';
  }
}

// vault(required) lazily supplies an official backend with a pinned root, or
// undefined if locked and optional. Never catch backend corruption as absence.
// extras.index is the plaintext header index of the encrypted store and
// extras.state() tells why vault() supplied nothing: 'locked' means the volume
// is mounted but this Host holds no grant; 'absent' means it is not mounted.
export class SessionRouter {
  constructor(plain, vault, work, errors, extras = {}) { Object.assign(this,{plain,vault,work,errors},extras); }
  async create(header, options) {
    const secure = await isVaultSessionOrigin(header.cwd,this.work);
    const v = await this.vault(secure);
    if (secure && !v) throw new Error('encrypted session store is locked');
    const other = secure ? this.plain : v;
    if (other && await other.stat(header.id,options)) throw new this.errors.SessionAlreadyExistsError(header.id);
    const created = await (secure ? v : this.plain).create(header,options);
    // Keep the plaintext index current for the next lock; a created session is durable regardless.
    if (secure && this.index) {
      const stored = await v.stat(header.id,options).catch(error => { this.index.report(error); return undefined; });
      if (stored) await this.index.record([stored],{full:false});
    }
    return created;
  }
  async find(id, options) {
    const v = await this.vault(false), s = await v?.stat(id,options), p = await this.plain.stat(id,options);
    if (p && s) throw new Error('duplicate session id across persistence roots');
    // A not-yet-migrated protected log must not be opened for new plaintext writes.
    if (p) {
      let protectedOrigin;
      try { protectedOrigin = await isVaultSessionOrigin(p.header.cwd,this.work); }
      catch (error) {
        // Existing ordinary projects can have been renamed or removed since
        // creation. A literal path under the mount already matched above;
        // don't break an ordinary historical log solely for a missing cwd.
        if (error.code !== 'ENOENT') throw error;
      }
      if (protectedOrigin) throw new Error('protected session requires offline migration');
      return [this.plain,p];
    }
    if (s) return [v,s];
    // Mounted but unauthorized: report the last verified header instead of an
    // absence, so the workspace registry neither hides nor prunes the session.
    if (!v && this.state?.() === 'locked') { const cached = this.index?.snapshot(id); if (cached) return [undefined,cached]; }
    return [];
  }
  async stat(id,options) { return (await this.find(id,options))[1]; }
  async open(id,access,options) {
    const [store, snapshot] = await this.find(id,options);
    if (!store) throw snapshot ? new EncryptedSessionStoreLockedError(id) : new this.errors.SessionPersistenceNotFoundError(id);
    return store.open(id,access,options);
  }
  async list(options) {
    const v = await this.vault(false);
    const rows = [...await this.plain.list(options)];
    if (v) {
      const stored = this.index ? await this.index.refresh(() => v.list(options)) : await v.list(options);
      rows.push(...stored);
    } else if (this.state?.() === 'locked') {
      // Unreadable, but present: listed from the index so Workspaces keep showing them.
      rows.push(...(this.index?.snapshots() ?? []));
    }
    if (new Set(rows.map(r=>r.header.id)).size !== rows.length) throw new Error('duplicate session id across persistence roots');
    return rows;
  }
  async flush() {
    const v = await this.vault(false);
    const results = await Promise.allSettled([this.plain.flush(),v?.flush(),this.index?.flush()]);
    const errors = results.filter(r=>r.status==='rejected').map(r=>r.reason);
    if(errors.length) throw new AggregateError(errors,'session persistence flush failed');
  }
}
