import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,mkdir,symlink,writeFile,readdir,stat,readFile,rename} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {scopedJsonl} from '../session-router.js';
import * as routerService from '../session-service.js';
const bin=fileURLToPath(new URL('../bin/',import.meta.url));
test('offline cutover preserves IDs, plain store inode, rollback and unmount',{skip:!process.env.DSH_INSTALL_DIR||!existsSync('/dev/fuse')||!existsSync(join(bin,'gocryptfs-gate'))},async()=>{
 const tmp=await mkdtemp('/var/tmp/dsh-routing-fixture-'),home=join(tmp,'.dsh'),root=join(home,'sessions'),work=join(tmp,'dsh-vault/work');
 const savedHome=process.env.HOME;process.env.HOME=tmp;
 const env={...process.env,DSH_HOME:home,PATH:join(tmp,'bin')+':'+process.env.PATH};
 const helper=(op,input)=>execFileSync(join(bin,'workspace-vault-web'),[op],{env,input});
 const req=createRequire(join(env.DSH_INSTALL_DIR,'package.json'));const {Context}=await import(req.resolve('@deepseek-ai/cordis'));const jsonl=await import(req.resolve('@deepseek-ai/dsh-session-persistence-jsonl'));
 let mounted=false,plugin;
 try{
  await mkdir(root,{recursive:true});await mkdir(join(tmp,'.local/bin'),{recursive:true});await mkdir(join(tmp,'bin'));
  const exe=execFileSync('sh',['-c','command -v gocryptfs'],{encoding:'utf8'}).trim();await symlink(exe,join(tmp,'.local/bin/gocryptfs'));
  // The temporary fixture has no systemd unit. Only this child command sees this stub.
  await writeFile(join(tmp,'bin/systemctl'),'#!/bin/sh\nprintf "inactive\\n"\n',{mode:0o700});
  const pw=randomBytes(24).toString('hex');helper('init',pw);helper('mount',pw);mounted=true;
  const ctx=new Context(),old=await scopedJsonl(ctx,jsonl,{root,compression:'zstd'});
  let plain,secure;
  try{for(const [id,cwd] of [['ordinary',tmp],['private',work]]){const h=await old.store.create({id,cwd,version:4,createdAt:1,isSeeded:false,delegationDepth:0});await h.flush();await h.close();}
   plain=(await old.store.stat('ordinary')).location.path;secure=(await old.store.stat('private')).location.path;
  }finally{await old.close();}
  const inode=(await stat(plain)).ino,bytes=await readFile(secure);
  execFileSync(process.execPath,[join(bin,'migrate-vault-sessions.mjs'),'--apply'],{env});
  assert.equal((await stat(plain)).ino,inode);assert.ok(!existsSync(secure));
  plugin=ctx.plugin(routerService,{root,compression:'zstd'});await plugin.await();const store=ctx.reflect.get('sessionPersistence');
  assert.deepEqual((await store.list()).map(s=>s.header.id).sort(),['ordinary','private']);const h=await store.open('private','write');await h.flush();await h.close();
  const fresh=await store.create({id:'new-in-rsi',cwd:join(work,'rsi'),version:4,createdAt:2,isSeeded:false,delegationDepth:0});
  try { await fresh.flush(); } finally { await fresh.close(); }
  assert.equal((await store.stat('new-in-rsi')).header.id,'new-in-rsi');
  await plugin.dispose();plugin=undefined;
  const backup=(await readdir(home)).find(n=>n.startsWith('vault-sessions-rollback-'));assert.ok(backup);
  execFileSync(process.execPath,[join(bin,'verify-vault-sessions.mjs'),join(home,backup)],{env});
  const oldPath=join(home,backup,secure.slice(root.length+1));assert.deepEqual(await readFile(oldPath),bytes);
  assert.ok(!existsSync(secure)); await rename(join(oldPath,'..'),join(secure,'..'));assert.deepEqual(await readFile(secure),bytes);
  const recovered=await scopedJsonl(ctx,jsonl,{root,compression:'zstd'});try{assert.ok(await recovered.store.stat('private'));}finally{await recovered.close();}
 } finally{try{await plugin?.dispose();if(mounted)helper('unmount');await rm(tmp,{recursive:true,force:true});}finally{process.env.HOME=savedHome;}}
});
