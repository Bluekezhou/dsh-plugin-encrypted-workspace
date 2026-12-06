import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtemp,mkdir,readdir,rm} from 'node:fs/promises';
import * as service from '../session-service.js';

test('host plugin exports a reachable service while the vault is locked',{skip:!process.env.DSH_INSTALL_DIR},async t=>{
 const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
 const {Context}=await import(req.resolve('@deepseek-ai/cordis'));
 const tmp=await mkdtemp(join(tmpdir(),'vault-host-')); t.after(()=>rm(tmp,{recursive:true,force:true}));
 const old=process.env.HOME;process.env.HOME=tmp;t.after(()=>{process.env.HOME=old;});
 const work=join(tmp,'dsh-vault/work'),root=join(tmp,'ordinary'); await mkdir(work,{recursive:true});await mkdir(root);
 const ctx=new Context();
 // A stand-in registry exercises the optional wiring without dsh-workspace.
 ctx.provide('workspaceRegistry',{list:()=>[]});
 const fiber=ctx.plugin(service,{root,compression:'zstd'});
 try{await fiber.await();const s=ctx.reflect.get('sessionPersistence');assert.ok(s);
 const header={id:'normal',version:4,createdAt:1,cwd:tmp,isSeeded:false,delegationDepth:0};
 const h=await s.create(header);await h.flush();await h.close();assert.equal((await s.stat('normal')).header.id,'normal');
 await assert.rejects(s.create({...header,id:'private',cwd:work}),/locked/);
 assert.deepEqual(await readdir(work),[]);assert.deepEqual((await s.list()).map(r=>r.header.id),['normal']);
 // The panel's repair facility exists without a Workspace registry and refuses while the volume is not readable.
 const facility=ctx.reflect.get('encryptedWorkspaceSessions');assert.equal(typeof facility.reattachUngrouped,'function');
 await new Promise(resolve=>setImmediate(resolve)); // the registry wiring is an optional child fiber
 await assert.rejects(facility.reattachUngrouped(),/locked/); // wired to the registry, but nothing is mounted
 await assert.rejects(readdir(join(tmp,'encrypted-workspace')),{code:'ENOENT'}); // nothing is written before a volume was read
 }finally{await fiber.dispose();}
});
