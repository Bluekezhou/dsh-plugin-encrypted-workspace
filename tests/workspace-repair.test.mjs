import test from 'node:test';
import assert from 'node:assert/strict';
import { reattachUngrouped } from '../workspace-repair.js';

const header = (id, cwd, createdAt) => ({ id, cwd, createdAt, version: 4, isSeeded: false, delegationDepth: 0 });

// Minimal Workspace double: prepending attach and DOM-like insert, as dsh-workspace does.
function workspace(path, members = []) {
  const state = { ids: members.map(([id]) => id), createdAt: new Map(members), path, attachFails: false };
  state.entity = {
    id: path,
    get path() { return path; },
    get sessionIds() { return [...state.ids]; },
    async attachSession(id) { if (state.attachFails) throw new Error('attach refused'); if (!state.ids.includes(id)) state.ids.unshift(id); },
    async insertSessionBefore(id, before) {
      if (!state.ids.includes(id)) throw new Error('not accounted');
      state.ids = state.ids.filter(other => other !== id);
      const at = before === undefined ? state.ids.length : state.ids.indexOf(before);
      state.ids.splice(at < 0 ? state.ids.length : at, 0, id);
    },
  };
  return state;
}

test('returns unaccounted encrypted sessions to the Workspace at their cwd, ordered by creation time', async () => {
  const rsi = workspace('/vault/rsi', [['stayed', 300]]), other = workspace('/vault/other', [['plain-member', 10]]);
  // The store listing: every vault session, accounted or not, each carrying its header.
  const rows = [
    header('stayed', '/vault/rsi', 300), header('new', '/vault/rsi', 400), header('elsewhere', '/vault/removed', 50), header('plain-member', '/vault/other', 10),
    header('mid', '/vault/rsi', 200), header('old', '/vault/rsi', 100),
  ].map(header => ({ header }));
  const vault = { list: async () => rows };
  const registry = { list: () => [rsi.entity, other.entity], resolveByPath: async cwd => ({ '/vault/rsi': rsi.entity, '/vault/other': other.entity })[cwd] };
  const stat = async id => rows.find(row => row.header.id === id);
  const result = await reattachUngrouped({ registry, vault, stat });
  assert.deepEqual(result, { attached: ['old', 'mid', 'new'], skipped: ['elsewhere'] });
  assert.deepEqual(rsi.entity.sessionIds, ['new', 'stayed', 'mid', 'old']); // newest first; the session that stayed keeps its rank
  assert.deepEqual(other.entity.sessionIds, ['plain-member']);               // an accounted session is left alone
});

test('a failed placement is reported and skipped; a vanished cwd stays Ungrouped', async () => {
  const rsi = workspace('/vault/rsi'); rsi.attachFails = true;
  const warnings = [];
  const vault = { list: async () => [header('refused', '/vault/rsi', 1), header('gone', '/vault/gone', 2), header('nocwd', undefined, 3)].map(header => ({ header })) };
  const registry = { list: () => [rsi.entity], resolveByPath: async cwd => (cwd === '/vault/rsi' ? rsi.entity : undefined) };
  const result = await reattachUngrouped({ registry, vault, stat: async () => undefined, log: { warn: message => warnings.push(message) } });
  assert.deepEqual(result.attached, []);
  assert.deepEqual(result.skipped.sort(), ['gone', 'nocwd', 'refused']);
  assert.equal(warnings.length, 1); // only the refused attach is logged; a missing Workspace is the normal case
  assert.deepEqual(rsi.entity.sessionIds, []);
});
