#!/usr/bin/env node
// Default: read-only inventory. --apply: offline, retaining originals outside
// the JSONL scan root; never silently replace an existing destination.
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {join,relative,dirname,basename,isAbsolute} from 'node:path';
import {homedir} from 'node:os';
import {constants,createReadStream} from 'node:fs';
import {copyFile,lstat,mkdir,mkdtemp,open,readdir,realpath,rename} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {pinSessionVolume} from '../session-volume.js';
import {scopedJsonl} from '../session-router.js';
import {isVaultSessionOrigin} from '../session-origin.js';
const args=process.argv.slice(2);assert.ok(!args.length || (args.length===1 && args[0]==='--apply'),'usage: migrate-vault-sessions.mjs [--apply]');
const apply=args.length>0,home=homedir(),work=join(home,'dsh-vault/work'),root=join(process.env.DSH_HOME||join(home,'.dsh'),'sessions');
const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
const {Context}=await import(req.resolve('@deepseek-ai/cordis'));
const jsonl=await import(req.resolve('@deepseek-ai/dsh-session-persistence-jsonl'));
const ctx=new Context(),src=await scopedJsonl(ctx,jsonl,{root,compression:'zstd'});
let pin,dst,backup;const locks=[],rows=[];
async function hash(path){const h=createHash('sha256');for await(const b of createReadStream(path))h.update(b);return h.digest('hex');}
async function absent(path){try{await lstat(path);return false;}catch(e){if(e.code==='ENOENT')return true;throw e;}}
function stopped(){const r=spawnSync('systemctl',['--user','show','dsh.service','--property=ActiveState','--value'],{encoding:'utf8'});assert.ok(r.status===0 && r.stdout.trim()==='inactive','stop dsh.service before --apply');}
try {
 if(apply) stopped();
 for(const {header,location} of await src.store.list()) {
   let selected;try{selected=await isVaultSessionOrigin(header.cwd,work);}catch(e){if(e.code!=='ENOENT')throw e;continue;}
   if(!selected)continue;
   assert.ok(location?.path,'missing historical artifact');const dir=dirname(location.path),rel=relative(root,dir);
   assert.ok(rel.split('/').length===2 && !rel.startsWith('..') && !isAbsolute(rel) && await realpath(dir)===dir,'unexpected source layout');
   rows.push({id:header.id,dir,rel});
 }
 console.log(`Selected ${rows.length} historical sessions by immutable origin.`);
 if(apply && rows.length){
   pin=await pinSessionVolume({create:true});
   for(const row of rows){
     const lock=await open(join(row.dir,'session.lock'),constants.O_RDWR|constants.O_CREAT|constants.O_NOFOLLOW,0o600);locks.push(lock);
     const r=spawnSync('flock',['-xn','3'],{stdio:['ignore','ignore','ignore',lock.fd]});assert.equal(r.status,0,'source session has a live writer');
     assert.ok(await absent(join(pin.root,row.rel)),'existing destination; inspect before retry');
   }
   const stage=await mkdtemp(join(pin.root,'.migration-stage-'));console.log('Encrypted staging directory:',basename(stage));
   for(const row of rows){const d=join(stage,row.rel);await mkdir(d,{recursive:true,mode:0o700});row.hashes=[];
     for(const e of await readdir(row.dir,{withFileTypes:true})){
       if(e.name==='session.lock')continue;assert.ok(e.isFile() && /^session\.v\d+\.jsonl\.zstd$/.test(e.name),'unrecognized source artifact');
       const p=join(row.dir,e.name),q=join(d,e.name),sum=await hash(p);await copyFile(p,q,constants.COPYFILE_EXCL);
       const fd=await open(q,'r');try{await fd.sync();}finally{await fd.close();}
       assert.equal(await hash(q),sum);row.hashes.push([p,sum]);
     }
   }
   dst=await scopedJsonl(ctx,jsonl,{root:stage,compression:'zstd'});
   for(const row of rows){const h=await dst.store.open(row.id,'read');try{await h.read();}finally{await h.close();}}
   await dst.close();dst=undefined;
   for(const {hashes} of rows)for(const [p,sum] of hashes)assert.equal(await hash(p),sum,'source changed');
   stopped(); backup=await mkdtemp(join(dirname(root),'vault-sessions-rollback-'));console.log('Plaintext rollback directory:',backup);
   for(const row of rows){const target=join(pin.root,row.rel),old=join(backup,row.rel);await mkdir(dirname(target),{recursive:true,mode:0o700});await mkdir(dirname(old),{recursive:true,mode:0o700});
     assert.ok(await absent(target) && await absent(old));await rename(join(stage,row.rel),target);await rename(row.dir,old);
   }
   const verify=spawnSync(process.execPath,[new URL('./verify-vault-sessions.mjs',import.meta.url).pathname,backup],{stdio:'inherit'});
   assert.equal(verify.status,0,'post-publish verification failed; keep rollback and do not start the new provider');
   console.log(`Migrated ${rows.length}; ordinary session directories untouched. Keep rollback until cold resume succeeds.`);
 }
}finally{await dst?.close();await pin?.close();for(const l of locks)await l.close();await src.close();}
