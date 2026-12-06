import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { chmod, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as service from '../session-service.js';

// Against the real @deepseek-ai/dsh-workspace. A locked volume answers lookups
// with EACCES; the registry then hides the session and prunes it from the
// durable record at the next Workspace write. With the index, the same lock
// neither hides nor prunes. The control run shows the pruning without it.
test('the registry keeps indexed encrypted sessions through a lock and a later write',{skip:!process.env.DSH_INSTALL_DIR||process.geteuid()===0},async t=>{
  const req=createRequire(join(process.env.DSH_INSTALL_DIR,'package.json'));
  const load=n=>import(req.resolve('@deepseek-ai/'+n));
  const [{Context},{default:Storage},jsonStorage,storageDomain,{default:WorkspaceRegistry},jsonl]=
    await Promise.all(['cordis','dsh-storage','dsh-storage-json','dsh-storage-domain','dsh-workspace','dsh-session-persistence-jsonl'].map(load));
  const tmp=await mkdtemp(join(tmpdir(),'vault-registry-'));const savedHome=process.env.HOME;process.env.HOME=tmp;
  t.after(async()=>{process.env.HOME=savedHome;await chmod(join(tmp,'dsh-vault/work'),0o700).catch(()=>{});await rm(tmp,{recursive:true,force:true});});
  const work=join(tmp,'dsh-vault/work'),rsi=join(work,'rsi'),lock=join(tmp,'encrypted-workspace','vault-index.json');
  await mkdir(rsi,{recursive:true,mode:0o700});
  const header=(id,createdAt)=>({id,version:4,createdAt,cwd:rsi,isSeeded:false,delegationDepth:0});
  // The gate socket of a mounted volume that holds no grant for this process.
  const socket=join(tmp,'.local/state/workspace-vault',createHash('sha256').update(work).digest('hex').slice(0,24)+'.sock');
  await mkdir(join(socket,'..'),{recursive:true,mode:0o700});
  const gate=createServer(client=>client.on('data',()=>client.end(JSON.stringify({ok:true,allowed:false})+'\n'))).listen(socket);
  t.after(()=>new Promise(resolve=>gate.close(resolve)));
  await mkdir(join(lock,'..'),{recursive:true,mode:0o700});
  await writeFile(lock,JSON.stringify({version:1,sessions:{'kept-1':{header:header('kept-1',1),cwd:rsi},'kept-2':{header:header('kept-2',2),cwd:rsi}}}));

  // indexed: the encrypted sessions are known through the routed persistence.
  // Each run gets its own plain store and domain storage, like two installations.
  async function start(indexed,phase){
    const plain=join(tmp,`sessions-${indexed}-${phase}`),store=join(tmp,`storages-${indexed}`);
    for(const dir of [plain,store])await mkdir(dir,{recursive:true,mode:0o700});
    const ctx=new Context();
    const fibers=[ctx.plugin(Storage),ctx.plugin(jsonStorage,{root:store}),ctx.plugin(storageDomain,{backend:'json'}),
      ctx.plugin(indexed?service:jsonl,{root:plain,compression:'zstd'}),ctx.plugin(WorkspaceRegistry)];
    for(const fiber of fibers)await fiber.await();
    await new Promise(resolve=>setImmediate(resolve)); // the registry wiring is an optional child fiber
    return {ctx,registry:ctx.workspaceRegistry,persistence:ctx.reflect.get('sessionPersistence'),
      stop:async()=>{for(const fiber of fibers.reverse())await fiber.dispose();}};
  }
  for(const indexed of [true,false])try{
    // Before the lock: the Workspace accounts both sessions.
    const open=await start(indexed,'open');
    try{
      if(!indexed)for(const id of ['kept-1','kept-2']){ // the control keeps them as ordinary stored sessions
        const handle=await open.persistence.create(header(id,id==='kept-1'?1:2));await handle.flush();await handle.close();
      }
      const workspace=await open.registry.create(rsi,'rsi');
      for(const id of ['kept-1','kept-2'])await workspace.attachSession(id);
      assert.deepEqual([...workspace.sessionIds].sort(),['kept-1','kept-2']);
    }finally{await open.stop();}
    // A fresh Host after a restart: the volume denies every lookup.
    await chmod(work,0o000);
    const locked=await start(indexed,'locked');
    try{
      const workspace=locked.registry.list().find(w=>w.path===rsi);assert.ok(workspace);
      assert.deepEqual([...workspace.sessionIds].sort(),indexed?['kept-1','kept-2']:[]); // hidden only without the index
      await workspace.setTitle('renamed'); // any write used to prune what the registry could not resolve
      await chmod(work,0o700);
      assert.deepEqual([...workspace.sessionIds].sort(),indexed?['kept-1','kept-2']:[]); // and the pruning was permanent
    }finally{await locked.stop();}
  }finally{await chmod(work,0o700).catch(()=>{});}
});
