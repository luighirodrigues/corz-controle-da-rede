import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createTestDatabase, testDatabaseUrl} from './postgres-fixture.mjs';

// The schema is applied per connection through the pool's own `options`
// channel; a `?options=` URL parameter is refused by the connection guard.
const databaseOptionsFor = (schema) => `-c search_path=${schema}`;
const config = (databaseUrl, port) => ({port,host:'127.0.0.1',appOrigin:'http://localhost:3080',nodeEnv:'test',cookieSecure:false,mfaKey:Buffer.alloc(32,1).toString('base64'),setupToken:'test-install-token-long-enough',databaseUrl,resolverUsername:'u',resolverPassword:'p',requestTimeoutMs:200,syncIntervalSeconds:30,retentionDays:90});

test('server checks the schema, starts, runs the initial sync and closes the database cleanly',async t=>{
  const {startServer}=await import('../server/index.mjs');
  const fixture=await createTestDatabase(t);
  const source=createServer((req,res)=>{res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url.startsWith('/control/status')?{version:'v0.107.79',protection_enabled:true}:req.url.startsWith('/control/querylog')?{data:[],oldest:''}:{user_rules:[]}));});
  source.listen(0,'127.0.0.1');await new Promise(r=>source.once('listening',r));
  let running;
  try{
    running=await startServer({dev:false,logger:{info(){},error(){}},config:{...config(testDatabaseUrl(),0),databaseOptions:databaseOptionsFor(fixture.schema),resolverUrl:`http://127.0.0.1:${source.address().port}`}});
    assert.equal(running.server.listening,true);
    await running.sync.run();assert.equal((await running.sync.status()).complete,true);
    const repo=running.db;
    await running.close();assert.equal(running.server.listening,false);running=null;
    await assert.rejects(repo.query('SELECT 1'));
  }finally{if(running)await running.close();await new Promise(r=>source.close(r));}
});

test('server refuses to listen when the database has pending migrations',async t=>{
  const {startServer}=await import('../server/index.mjs');
  const fixture=await createTestDatabase(t,{applyMigrations:false});
  await assert.rejects(
    startServer({dev:false,logger:{info(){},error(){}},config:{...config(testDatabaseUrl(),0),databaseOptions:databaseOptionsFor(fixture.schema),resolverUrl:'http://127.0.0.1:1'}}),
    /Banco de dados sem migrações aplicadas/,
  );
});
