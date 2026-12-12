import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { VaultIndex, LOCKED_REVISION } from '../vault-index.js';

const header = (id, cwd) => ({ id, version: 4, createdAt: 5, cwd, isSeeded: false, delegationDepth: 0 });

test('records verified cwds, survives reload and drops sessions the store no longer holds', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'vault-index-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const real = join(tmp, 'real'), alias = join(tmp, 'alias'); await mkdir(real); await symlink(real, alias);
  const file = join(tmp, 'state', 'vault-index.json');
  const index = new VaultIndex(file); await index.load();
  assert.deepEqual(index.snapshots(), []); // no file yet: empty, not an error
  await index.record([{ header: header('a', alias) }, { header: header('b', join(real, 'gone')) }, null]);
  assert.equal(index.matches('a', real), true);                 // canonical, not the link spelling
  assert.equal(index.matches('a', alias), false);
  assert.equal(index.matches('b', join(real, 'gone')), true);   // unresolvable: keeps the recorded spelling
  assert.equal(index.snapshot('a').revision, LOCKED_REVISION);
  assert.equal(index.snapshot('missing'), undefined);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal((await stat(join(tmp, 'state'))).mode & 0o777, 0o700);
  const reloaded = new VaultIndex(file); await reloaded.load();
  assert.deepEqual(reloaded.snapshots().map(s => s.header.id).sort(), ['a', 'b']);
  await reloaded.record([{ header: header('a', alias) }]);                 // full listing: b is gone
  assert.deepEqual(reloaded.snapshots().map(s => s.header.id), ['a']);
  await reloaded.record([{ header: header('c', real) }], { full: false }); // a creation only adds
  assert.deepEqual(reloaded.snapshots().map(s => s.header.id), ['a', 'c']);
});

test('unreadable or unknown content starts empty and is reported, never thrown', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'vault-index-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const file = join(tmp, 'vault-index.json'), reported = [];
  await writeFile(file, '{not json');
  const index = new VaultIndex(file); index.onError = error => reported.push(error); await index.load();
  assert.deepEqual(index.snapshots(), []); assert.equal(reported.length, 1);
  await writeFile(file, JSON.stringify({ version: 2, sessions: { x: header('x', tmp) } }));
  const other = new VaultIndex(file); other.onError = error => reported.push(error); await other.load();
  assert.deepEqual(other.snapshots(), []); assert.equal(reported.length, 2);
  await writeFile(file, JSON.stringify({ version: 1, sessions: { x: { header: header('other', tmp) }, y: { header: header('y', tmp) } } }));
  const partial = new VaultIndex(file); partial.onError = error => reported.push(error); await partial.load();
  assert.deepEqual(partial.snapshots().map(s => s.header.id), ['y']); // an entry whose id disagrees with its header is dropped
  // A write failure is reported and never rejects the persistence caller.
  const blocked = new VaultIndex(join(file, 'nested', 'index.json')); blocked.onError = error => reported.push(error);
  await blocked.record([{ header: header('x', tmp) }]);
  assert.equal(blocked.matches('x', tmp), true); assert.equal(reported.length, 3);
});

test('failed atomic replacement retries identical snapshots, then skips clean writes', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'vault-retry-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const file = join(tmp, 'vault-index.json'), index = new VaultIndex(file), errors = [];
  index.onError = error => { errors.push(error); throw Error('broken logger'); };
  await mkdir(file); // obstruct rename after the temporary file has been written
  const rows = [{ header: header('a', tmp) }];
  await index.record(rows);
  assert.equal(errors.length, 1);
  assert.equal(index.matches('a', tmp), true);
  await rm(file, { recursive: true });
  await index.record(rows);
  const reloaded = new VaultIndex(file); await reloaded.load();
  assert.equal(reloaded.matches('a', tmp), true);
  const before = await stat(file);
  await index.record(rows);
  await index.flush();
  assert.equal((await stat(file)).ino, before.ino);
  assert.equal(errors.length, 1);
});

test('concurrent partial records build on the preceding canonicalized snapshot', async t => {
  const tmp = await mkdtemp(join(tmpdir(), 'vault-queue-')); t.after(() => rm(tmp, { recursive: true, force: true }));
  const file = join(tmp, 'vault-index.json'), index = new VaultIndex(file);
  const slow = Promise.withResolvers(), started = Promise.withResolvers();
  index.canonicalCwd = async cwd => {
    if (cwd === 'first') { started.resolve(); await slow.promise; }
    return cwd;
  };
  const add = id => index.record([{ header: header(id, id) }], { full: false });
  const first = add('first'); await started.promise;
  const second = add('second');
  slow.resolve();
  await Promise.all([first, second]);
  const reloaded = new VaultIndex(file); await reloaded.load();
  for (const snapshot of [index, reloaded]) assert.deepEqual(snapshot.snapshots().map(s => s.header.id), ['first', 'second']);
});
