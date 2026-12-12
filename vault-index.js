import { realpath } from 'node:fs/promises';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { dirname } from 'node:path';

/** Revision of a session served from this index: its log is unreadable, so nothing can have changed. */
export const LOCKED_REVISION = 'encrypted-workspace:vault-index:locked';

const usable = (id, entry) => entry?.header?.id === id && Number.isSafeInteger(entry.header.createdAt);
const sameHeader = (left, right) => JSON.stringify(left) === JSON.stringify(right);

/**
 * Plaintext, metadata-only index of the encrypted session store.
 *
 * The workspace registry keeps an accounted session in its Workspace only while
 * the immutable header cwd resolves (realpath) to the Workspace path, or is
 * missing (ENOENT). While the volume is mounted but this Host holds no grant,
 * lookups fail with EACCES and the headers themselves are unreadable, so the
 * registry would hide every encrypted session and prune it from the durable
 * record at the next Workspace write. This index keeps the headers and the
 * canonical cwds verified while the volume was readable, so membership can be
 * vouched for and the sessions listed in that window.
 *
 * It holds no titles, events or file names beyond each session's cwd; session
 * ids are already stored in plaintext by the workspace registry itself.
 */
export class VaultIndex {
  constructor(file) {
    this.file = file; this.entries = new Map(); this.dirty = false;
    this.canonical = new Map(); this.tail = Promise.resolve(); this.onError = () => {};
  }

  /** Read the persisted index. An unreadable or unknown file starts empty and is reported, never thrown. */
  async load() {
    let text;
    try { text = await readFile(this.file, 'utf8'); }
    catch (error) { if (error.code !== 'ENOENT') this.report(error); return; }
    try {
      const parsed = JSON.parse(text);
      if (parsed?.version !== 1 || parsed.sessions === null || typeof parsed.sessions !== 'object') throw new Error('unknown vault index format');
      for (const [id, entry] of Object.entries(parsed.sessions)) {
        if (!usable(id, entry)) continue;
        this.entries.set(id, { header: entry.header, cwd: typeof entry.cwd === 'string' ? entry.cwd : undefined });
      }
    } catch (error) { this.entries.clear(); this.report(error); }
  }

  /** The membership fact: this session's cwd resolved to exactly `path` while the volume was readable. */
  matches(id, path) { return this.entries.get(id)?.cwd === path; }

  snapshot(id) { const entry = this.entries.get(id); return entry && { header: entry.header, revision: LOCKED_REVISION }; }

  snapshots() { return [...this.entries.keys()].map(id => this.snapshot(id)); }

  /**
   * Record the given encrypted sessions. A full recording (a store listing)
   * also drops sessions the store no longer holds; a partial one only adds.
   * Persistence failures are reported and never break the persistence caller.
   */
  record(snapshots, { full = true } = {}) {
    return this.#enqueue(() => this.#record(snapshots, full));
  }

  // Order the listing itself with incremental updates: a slow listing taken
  // before a creation must not erase that session when its read completes.
  refresh(list) {
    return this.#enqueue(async () => {
      const snapshots = await list(); // store failures must reach the caller
      await this.#record(snapshots, true);
      return snapshots;
    });
  }

  flush() { return this.#enqueue(() => this.#persist()); }

  #enqueue(operation) {
    const result = this.tail.then(operation);
    this.tail = result.catch(() => {}); // a failed list must not poison later updates
    return result;
  }

  async #record(snapshots, full) {
    try {
      const next = full ? new Map() : new Map(this.entries);
      for (const snapshot of snapshots) {
        const header = snapshot?.header;
        if (!header || typeof header.id !== 'string') continue;
        next.set(header.id, { header, cwd: header.cwd === undefined ? undefined : await this.canonicalCwd(header.cwd) });
      }
      if (!this.same(next)) {
        this.entries = next;
        this.dirty = true;
      }
      await this.#persist();
    } catch (error) { this.report(error); }
  }

  async #persist() {
    if (!this.dirty) return;
    try {
      const tmp = `${this.file}.${process.pid}.tmp`;
      await mkdir(dirname(this.file), { recursive: true, mode: 0o700 });
      await writeFile(tmp, this.serialize(), { mode: 0o600 });
      await rename(tmp, this.file);
      this.dirty = false; // only the atomic replacement acknowledges this snapshot
    } catch (error) { this.report(error); }
  }

  async canonicalCwd(cwd) {
    const cached = this.canonical.get(cwd);
    if (cached !== undefined) return cached;
    // A directory that is gone keeps its recorded spelling: the registry itself
    // retains membership for an unresolvable cwd (ENOENT), and so must this index.
    try { const resolved = await realpath(cwd); this.canonical.set(cwd, resolved); return resolved; }
    catch { return cwd; }
  }

  same(next) {
    return next.size === this.entries.size && [...next].every(([id, entry]) => {
      const prior = this.entries.get(id);
      return prior?.cwd === entry.cwd && sameHeader(prior.header, entry.header);
    });
  }

  serialize() {
    return JSON.stringify({ version: 1, sessions: Object.fromEntries([...this.entries].map(([id, e]) => [id, { header: e.header, cwd: e.cwd }])) });
  }

  report(error) { try { this.onError(error); } catch { /* reporting must never break persistence */ } }
}
