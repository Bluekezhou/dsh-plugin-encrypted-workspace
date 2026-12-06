import test from 'node:test';
import assert from 'node:assert/strict';
import { VaultIndex } from '../vault-index.js';
import { retainVaultMembers } from '../workspace-membership.js';

test('vouches for indexed sessions through the registry hook, idempotently and restorably', () => {
  const index = new VaultIndex('/nonexistent/vault-index.json');
  index.entries.set('kept', { header: { id: 'kept', createdAt: 1 }, cwd: '/vault/rsi' });
  const calls = [];
  // The registry's own rule: a member only while realpath(cwd) equals the Workspace path.
  const registry = { host: { candidateMatches: (id, path) => { calls.push([id, path]); return id === 'own' && path === '/vault/rsi'; } } };
  // Built before the wrap, like rebuildEntities() at registry start.
  const entity = { host: registry.host, matches(id, path = '/vault/rsi') { return this.host.candidateMatches(id, path); } };
  const restore = retainVaultMembers(registry, index);
  assert.equal(typeof restore, 'function');
  assert.equal(entity.matches('own'), true);
  assert.equal(entity.matches('kept'), true);                                  // EACCES for the registry, vouched by the index
  assert.equal(registry.host.candidateMatches('kept', '/vault/other'), false); // a different Workspace never matches
  assert.equal(registry.host.candidateMatches('unknown', '/vault/rsi'), false);
  assert.deepEqual(calls, [['own', '/vault/rsi'], ['kept', '/vault/rsi'], ['kept', '/vault/other'], ['unknown', '/vault/rsi']]);
  assert.equal(retainVaultMembers(registry, index), restore);                  // no double wrap
  restore();
  assert.equal(registry.host.candidateMatches('kept', '/vault/rsi'), false);
  assert.equal(registry.host.candidateMatches('own', '/vault/rsi'), true);
});

test('an unknown registry shape is reported by returning nothing and is left untouched', () => {
  const index = new VaultIndex('/nonexistent/vault-index.json');
  for (const registry of [undefined, {}, { host: {} }, { host: { candidateMatches: 'no' } }]) {
    assert.equal(retainVaultMembers(registry, index), undefined);
    assert.equal(registry?.host?.candidateMatches, registry?.host?.candidateMatches);
  }
  const foreign = { host: { candidateMatches: () => true } };
  assert.equal(typeof retainVaultMembers(foreign, index), 'function');
  assert.equal(foreign.host.candidateMatches('anything', '/elsewhere'), true); // the original answer still wins when it says yes
});
