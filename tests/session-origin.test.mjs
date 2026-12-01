import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdir, mkdtemp, rm, symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { isVaultSessionOrigin } from '../session-origin.js';

test('select immutable origin, not a string prefix or encoded bucket', async t => {
  const base = await mkdtemp(join(tmpdir(), 'vault-origin-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const work = join(base, 'work'), ordinary = join(base, 'work-old');
  await mkdir(work); await mkdir(ordinary);
  await symlink(work, join(base, 'alias'));
  assert.equal(await isVaultSessionOrigin(undefined, work), false);
  assert.equal(await isVaultSessionOrigin(work, work), true);
  assert.equal(await isVaultSessionOrigin(join(work, 'rsi'), work), true); // locked / missing
  assert.equal(await isVaultSessionOrigin(ordinary, work), false);
  assert.equal(await isVaultSessionOrigin(join(base, 'alias'), work), true);
  await assert.rejects(isVaultSessionOrigin('rsi', work));
  await assert.rejects(isVaultSessionOrigin(join(base, 'missing'), work));
});
