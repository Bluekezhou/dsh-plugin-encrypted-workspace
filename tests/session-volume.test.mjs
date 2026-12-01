import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdir, mkdtemp, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { matchesVaultMount, pinSessionVolume } from '../session-volume.js';

test('requires exact mount, source, uid and options', () => {
  const args = ['18','/vault/work','/vault/cipher',1000];
  const line = '18 1 0:88 / /vault/work rw,nosuid,nodev - fuse.gocryptfs /vault/cipher rw,user_id=1000';
  assert.equal(matchesVaultMount(line,...args),true);
  for (const change of [['/vault/work','/vault/other'],['/vault/cipher','/tmp/cipher'],['18 ','17 '],['1000','1001'],['nodev','dev'],['rw,user_id','rw,allow_other,user_id']]) assert.equal(matchesVaultMount(line.replace(...change),...args),false);
});
test('locked volume never creates plaintext directories',async t=>{
 const home=await mkdtemp(join(tmpdir(),'dsh-lock-')); t.after(()=>rm(home,{recursive:true,force:true}));
 const work=join(home,'dsh-vault/work'); await mkdir(work,{recursive:true});
 await assert.rejects(pinSessionVolume({home,create:true}),/locked/);
 assert.deepEqual(await readdir(work),[]);
});
