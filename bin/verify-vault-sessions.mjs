#!/usr/bin/env node
// Read-only verification of a completed migration, including history appended
// since cutover. The rollback path printed by the migration is required.
import assert from 'node:assert/strict';
import {join,dirname,basename} from 'node:path';
import {realpath,lstat} from 'node:fs/promises';
import {homedir} from 'node:os';
import {createRequire} from 'node:module';
import {scopedJsonl} from '../session-router.js';
import {pinSessionVolume} from '../session-volume.js';
import {isVaultSessionOrigin} from '../session-origin.js';
const [arg,...extra]=process.argv.slice(2);
assert.ok(arg&&!extra.length,'usage: verify-vault-sessions.mjs ABSOLUTE_ROLLBACK_DIRECTORY');
const base=await realpath(process.env.DSH_HOME||join(homedir(),'.dsh'));
const backup=await realpath(arg);assert.ok(arg===backup && dirname(backup)===base && /^vault-sessions-rollback-[a-zA-Z0-9]+$/.test(basename(backup)),'unexpected rollback directory');
assert.equal((await lstat(backup)).uid,process.geteuid());
const req=createRequire(process.env.DSH_INSTALL_DIR?join(process.env.DSH_INSTALL_DIR,'package.json'):await realpath(process.env.HOME+'/.local/share/dsh/node_modules/.bin/dsh'));
const {Context}=await import(req.resolve('@deepseek-ai/cordis'));
const mod=await import(req.resolve('@deepseek-ai/dsh-session-persistence-jsonl'));
const ctx=new Context(),handles=[],services=[];let lease;
async function start(root){const s=await scopedJsonl(ctx,mod,{root,compression:'zstd'});services.push(s);return s.store;}
try{
 lease=await pinSessionVolume();const before=await start(backup),after=await start(lease.root),plain=await start(join(base,'sessions'));
 const rows=await before.list();assert.ok(rows.length,'empty rollback directory');
 for(const {header} of rows){
  assert.ok(await isVaultSessionOrigin(header.cwd,join(homedir(),'dsh-vault/work')));
  assert.equal(await plain.stat(header.id),undefined,'migrated ID still present in default store');
  const old=await before.open(header.id,'read');handles.push(old);
  const current=await after.open(header.id,'read');handles.push(current);
  assert.deepEqual(current.header,old.header,'session header changed');
  assert.equal(current.inheritedEventCount,old.inheritedEventCount);
  const original=(await old.read()).events,restored=(await current.read(0,original.length)).events;
  // Never print chat content, even in the diagnostic from a failed assertion.
  const {isDeepStrictEqual}=await import('node:util');assert.ok(isDeepStrictEqual(restored,original),'historical event prefix differs');
  await current.close();await old.close();handles.length=0;
 }
 console.log(`Verified original headers, IDs and full event prefixes for ${rows.length} encrypted sessions; no default-store duplicates.`);
}finally{for(const h of handles.reverse())await h.close();for(const s of services.reverse())await s.close();await lease?.close();}
