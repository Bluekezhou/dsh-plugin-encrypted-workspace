#!/usr/bin/env node
// Read two-generation stores only through the installed JSONL backend. Work on
// copies inside the gated FUSE volume; never acquire historical source locks.
import { copyFile, lstat, mkdir, mkdtemp, readdir, realpath, rm } from 'node:fs/promises';
import { createReadStream, constants } from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { basename, join } from 'node:path';
import assert from 'node:assert/strict';
import { pinSessionVolume } from '../session-volume.js';
import { scopedJsonl } from '../session-router.js';
async function digest(path) { const hash=createHash('sha256'); for await (const b of createReadStream(path)) hash.update(b); return hash.digest('hex'); }
const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
const {Context}=await import(req.resolve('@deepseek-ai/cordis'));
const module=await import(req.resolve('@deepseek-ai/dsh-session-persistence-jsonl'));
const work=join(homedir(),'dsh-vault/work');
const key='--'+work.split('/').filter(Boolean).join('-')+'--';
const src=join(process.env.DSH_HOME||join(homedir(),'.dsh'),'sessions',key);
const lease=await pinSessionVolume({create:true});let scratch,root,backend;
try {
 root=await realpath(lease.root); scratch=await mkdtemp(join(lease.root,'.migration-probe-'));
 const ids=[];
 for(const s of await readdir(src,{withFileTypes:true})) {
   if(!s.isDirectory()) continue;
   const from=join(src,s.name),to=join(scratch,key,s.name);
   await mkdir(to,{recursive:true,mode:0o700});
   for(const e of await readdir(from,{withFileTypes:true})) {
     if(e.name==='session.lock') continue; // live leases are never copied
     assert.ok(e.isFile() && /^session\.v\d+\.jsonl\.zstd$/.test(e.name),'unexpected artifact');
     const original=join(from,e.name),copy=join(to,e.name), before=await digest(original);
     await copyFile(original,copy,constants.COPYFILE_EXCL);
     assert.equal(await digest(copy),before);assert.equal(await digest(original),before,'source changed; retry');
   }
   ids.push(s.name);
 }
 assert.ok(ids.length,'no historical session directories');
 const ctx=new Context();const start=()=>scopedJsonl(ctx,module,{root:scratch,compression:'zstd'});
 backend=await start();const lengths=new Map();
 for(const id of ids) {
   const wr=await backend.store.open(id,'write');
   try {assert.equal(wr.header.cwd,work);const {events}=await wr.read();assert.ok(events.length);
     const title=events.find(e=>e.type==='session/title');assert.ok(title,'no standalone title event in fixture');
     const event={...title,seq:events.length,time:Date.now()};
     await wr.append([event]);await wr.flush();lengths.set(id,events.length+1);
   }finally{await wr.close();}
 }
 await backend.close();backend=await start();
 for(const id of ids){const h=await backend.store.open(id,'read');try{assert.equal((await h.read()).events.length,lengths.get(id));}finally{await h.close();}}
 console.log(`Verified ${ids.length} historical copies: checksum, header, ID, append, flush and cold reopen.`);
} finally {
 try{await backend?.close();}finally{
   try{if(scratch){const name=basename(scratch);assert.match(name,/^\.migration-probe-[\w-]+$/);assert.equal(await realpath(scratch),join(root,name));assert.ok((await lstat(scratch)).isDirectory());await rm(scratch,{recursive:true});}}
   finally{await lease.close();}
 }
}
