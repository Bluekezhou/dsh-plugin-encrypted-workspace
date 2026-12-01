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

// vault(required) lazily supplies an official backend with a pinned root, or
// undefined if locked and optional. Never catch backend corruption as absence.
export class SessionRouter {
  constructor(plain, vault, work, errors) { Object.assign(this,{plain,vault,work,errors}); }
  async create(header, options) {
    const secure = await isVaultSessionOrigin(header.cwd,this.work);
    const v = await this.vault(secure);
    if (secure && !v) throw new Error('encrypted session store is locked');
    const other = secure ? this.plain : v;
    if (other && await other.stat(header.id,options)) throw new this.errors.SessionAlreadyExistsError(header.id);
    return (secure ? v : this.plain).create(header,options);
  }
  async find(id, options) {
    const v = await this.vault(false);
    const p = await this.plain.stat(id,options), s = await v?.stat(id,options);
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
    }
    return s ? [v,s] : p ? [this.plain,p] : [];
  }
  async stat(id,options) { return (await this.find(id,options))[1]; }
  async open(id,access,options) {
    const [store] = await this.find(id,options);
    if (!store) throw new this.errors.SessionPersistenceNotFoundError(id);
    return store.open(id,access,options);
  }
  async list(options) {
    const v = await this.vault(false);
    const rows = [...await this.plain.list(options),...v ? await v.list(options) : []];
    if (new Set(rows.map(r=>r.header.id)).size !== rows.length) throw new Error('duplicate session id across persistence roots');
    return rows;
  }
  async flush() {
    const v = await this.vault(false);
    const results = await Promise.allSettled([this.plain.flush(),v?.flush()]);
    const errors = results.filter(r=>r.status==='rejected').map(r=>r.reason);
    if(errors.length) throw new AggregateError(errors,'session persistence flush failed');
  }
}
