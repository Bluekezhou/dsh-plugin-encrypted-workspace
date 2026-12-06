import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { scopedJsonl, SessionRouter, EncryptedSessionStoreLockedError } from '../session-router.js';
import { VaultIndex } from '../vault-index.js';

test('official JSONL: create, cold reopen by ID and locked isolation',{skip:!process.env.DSH_INSTALL_DIR},async t=>{
  const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
  const load=n=>import(req.resolve('@deepseek-ai/'+n));
  const [{Context},module,errors]=await Promise.all(['cordis','dsh-session-persistence-jsonl','dsh-session-persistence'].map(load));
  const tmp=await mkdtemp(join(tmpdir(),'vault-route-'));t.after(()=>rm(tmp,{recursive:true,force:true}));
  const work=join(tmp,'work'),normal=join(tmp,'plain'),secret=join(tmp,'encrypted'),indexFile=join(tmp,'index','vault-index.json');
  for(const path of [work,normal,secret]) await mkdir(path);
  // 'open': the Host holds a grant. 'locked': mounted, no grant (a DSH restart). 'absent': not mounted.
  let access='open';
  async function setup(){const ctx=new Context();const start=root=>scopedJsonl(ctx,module,{root,compression:'zstd'});
  const p=await start(normal),s=await start(secret),index=new VaultIndex(indexFile);await index.load();
  return {r:new SessionRouter(p.store,async()=>access==='open'?s.store:undefined,work,errors,{index,state:()=>access}),p,s,index,close:async()=>{await s.close();await p.close();}};}
  const hdr=(id,cwd)=>({id,version:4,createdAt:1,cwd,isSeeded:false,delegationDepth:0});
  const a=await setup();try {
   const oldCwd=join(tmp,'discarded-project');await mkdir(oldCwd);
   for(const h of [hdr('ordinary',oldCwd),hdr('protected',join(work,'rsi'))]){const wr=await a.r.create(h);await wr.flush(); await wr.close();}
   assert.deepEqual((await a.p.store.list()).map(x=>x.header.id),['ordinary']);
   assert.deepEqual((await a.s.store.list()).map(x=>x.header.id),['protected']);
   assert.equal(a.index.snapshot('protected').header.cwd,join(work,'rsi')); // a creation is indexed for the next lock
  }finally{await a.close();}
  await rm(join(tmp,'discarded-project'),{recursive:true});
  const b=await setup();try{
   const old=await b.r.open('ordinary','read');assert.equal(old.header.id,'ordinary');await old.close();
   assert.deepEqual((await b.r.list()).map(x=>x.header.id).sort(),['ordinary','protected']);
   const wr=await b.r.open('protected','write');await wr.flush();await wr.close();
   assert.equal(b.index.matches('protected',join(work,'rsi')),true);

   // Mounted but unauthorized: the session is still listed and addressable, never read or written.
   access='locked';
   assert.deepEqual((await b.r.list()).map(x=>x.header.id).sort(),['ordinary','protected']);
   assert.equal((await b.r.stat('protected')).header.id,'protected');
   await assert.rejects(b.r.open('protected','read'),e=>e instanceof EncryptedSessionStoreLockedError&&e.code==='VAULT_LOCKED');
   await assert.rejects(b.r.open('protected','write'),EncryptedSessionStoreLockedError);
   await assert.rejects(b.r.create(hdr('never-plaintext',work)),/locked/);
   assert.equal(await b.p.store.stat('never-plaintext'),undefined);
   assert.equal((await b.s.store.open('protected','read')).header.id,'protected'); // untouched behind the lock
   await b.r.flush();

   // Not mounted at all: nothing to list, the id is simply absent.
   access='absent';
   assert.deepEqual((await b.r.list()).map(x=>x.header.id),['ordinary']);
   assert.equal(await b.r.stat('protected'),undefined);
   await assert.rejects(b.r.open('protected','read'),errors.SessionPersistenceNotFoundError);

   // Authorized again without a restart: the real store answers.
   access='open';
   const again=await b.r.open('protected','write');await again.flush();await again.close();
   assert.deepEqual((await b.r.list()).map(x=>x.header.id).sort(),['ordinary','protected']);
  }finally{await b.close();}
});
