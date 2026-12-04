import test from 'node:test';import assert from 'node:assert/strict';import {createServer} from 'node:http';import {mkdtempSync,rmSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';
test('server starts same-origin API, runs initial sync and closes cleanly with persistent state',async()=>{
  const {startServer}=await import('../server/index.mjs');
  const source=createServer((req,res)=>{res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url.startsWith('/control/status')?{version:'v0.107.79',protection_enabled:true}:req.url.startsWith('/control/querylog')?{data:[],oldest:''}:{user_rules:[]}));});
  source.listen(0,'127.0.0.1');await new Promise(r=>source.once('listening',r));
  const dir=mkdtempSync(join(tmpdir(),'corz-start-'));
  let running;
  try{running=await startServer({dev:false,config:{port:0,host:'127.0.0.1',appOrigin:'http://localhost:3080',nodeEnv:'test',cookieSecure:false,mfaKey:Buffer.alloc(32,1).toString('base64'),setupToken:'test-install-token-long-enough',dbPath:join(dir,'db.sqlite'),resolverUrl:`http://127.0.0.1:${source.address().port}`,resolverUsername:'u',resolverPassword:'p',requestTimeoutMs:200,syncIntervalSeconds:30,retentionDays:90},logger:{info(){},error(){}}});
    const response=await fetch(`http://127.0.0.1:${running.server.address().port}/api/session`);assert.equal(response.status,200);assert.equal((await response.json()).setupRequired,true);
    await running.sync.run();assert.equal(running.sync.status().complete,true);
    await running.close();assert.equal(running.server.listening,false);running=null;
  }finally{if(running)await running.close();await new Promise(r=>source.close(r));rmSync(dir,{recursive:true,force:true});}
});
