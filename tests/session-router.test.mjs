import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { scopedJsonl, SessionRouter } from '../session-router.js';

test('official JSONL: create, cold reopen by ID and locked isolation', {skip: !process.env.DSH_INSTALL_DIR}, async t=>{
 const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
 const load=n=>import(req.resolve('@deepseek-ai/'+n));
 const [{Context},module,errors]=await Promise.all(['cordis','dsh-session-persistence-jsonl','dsh-session-persistence'].map(load));
 const tmp=await mkdtemp(join(tmpdir(),'vault-route-'));t.after(()=>rm(tmp,{recursive:true,force:true}));
 const work=join(tmp,'work'),normal=join(tmp,'plain'),secret=join(tmp,'encrypted');
 for(const path of [work,normal,secret]) await mkdir(path);
 let locked=false;
 async function setup(){const ctx=new Context();const start=root=>scopedJsonl(ctx,module,{root,compression:'zstd'});
 const p=await start(normal),s=await start(secret);
 return {r:new SessionRouter(p.store,async()=>locked?undefined:s.store,work,errors),p,s,close:async()=>{await s.close();await p.close();}};}
 const hdr=(id,cwd)=>({id,version:4,createdAt:1,cwd,isSeeded:false,delegationDepth:0});
 const a=await setup();try {
  const oldCwd=join(tmp,'discarded-project');await mkdir(oldCwd);
  for(const h of [hdr('ordinary',oldCwd),hdr('protected',join(work,'rsi'))]){const wr=await a.r.create(h);await wr.flush(); await wr.close();}
  assert.deepEqual((await a.p.store.list()).map(x=>x.header.id),['ordinary']);
  assert.deepEqual((await a.s.store.list()).map(x=>x.header.id),['protected']);
 }finally{await a.close();}
 await rm(join(tmp,'discarded-project'),{recursive:true});
 const b=await setup();try{
  const old=await b.r.open('ordinary','read');assert.equal(old.header.id,'ordinary');await old.close();
  assert.deepEqual((await b.r.list()).map(x=>x.header.id).sort(),['ordinary','protected']);
  const wr=await b.r.open('protected','write');await wr.flush();await wr.close();
  locked=true;assert.deepEqual((await b.r.list()).map(x=>x.header.id),['ordinary']);
  await assert.rejects(b.r.create(hdr('never-plaintext',work)),/locked/);
  assert.equal(await b.p.store.stat('never-plaintext'),undefined);
 }finally{await b.close();}
});
