import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createTestDatabase} from './postgres-fixture.mjs';
async function fixture(t,{rules:initial=[],delay=0,timeout=false,external=false,onRead,failWrite=false}={}) {
  const {openDatabase}=await import('../server/db.mjs');const {createResolver}=await import('../server/resolver.mjs');const {createBlocks}=await import('../server/blocks.mjs');
  const db=openDatabase(await createTestDatabase(t));let rules=[...initial],writes=0,appliedAt=0,reads=0;const state={offline:false,checkDown:false};
  const server=createServer(async(req,res)=>{const url=new URL(req.url,'http://a');
    if(state.offline){res.writeHead(503);res.end('{}');return;}
    if(url.pathname==='/control/filtering/status'){reads++;rules=onRead?.({rules,reads,writes})??rules;res.setHeader('content-type','application/json');res.end(JSON.stringify({user_rules:rules}));return;}
    if(url.pathname==='/control/filtering/set_rules'){let raw='';for await(const chunk of req)raw+=chunk;if(failWrite){res.writeHead(503);res.end('{}');return;}rules=JSON.parse(raw).rules;writes++;appliedAt=Date.now();if(timeout){setTimeout(()=>res.end('{}'),300);return;}res.end('{}');return;}
    if(url.pathname==='/control/filtering/check_host'){if(state.checkDown){res.writeHead(503);res.end('{}');return;}const blocked=Date.now()-appliedAt>=delay&&(rules.some(x=>x.includes('example.com'))||external);res.setHeader('content-type','application/json');res.end(JSON.stringify({reason:blocked?'FilteredBlackList':'NotFilteredNotFound'}));return;}
    res.writeHead(404);res.end();
  });server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
  const resolver=createResolver({resolverUrl:`http://127.0.0.1:${server.address().port}`,resolverUsername:'u',resolverPassword:'p',requestTimeoutMs:80});
  const blocks=createBlocks({db,resolver,pollIntervalMs:10,convergenceTimeoutMs:120});
  t.after(async()=>{await new Promise(r=>server.close(r));await db.close();});
  return {db,blocks,resolver,state,rules:()=>rules,writes:()=>writes};
}
test('serial block writes preserve foreign rules, are idempotent and wait for filter convergence',async t=>{
  const {blocks,db,rules,writes}=await fixture(t,{rules:['! untouched','@@||safe.com^'],delay:30});
  const [one,two]=await Promise.all([blocks.add('example.com',{id:1,name:'Admin'}),blocks.add('example.com',{id:1,name:'Admin'})]);
  assert.equal(one.confirmed,true);assert.equal(two.confirmed,true);assert.equal(writes(),1);
  assert.deepEqual(rules(),['! untouched','@@||safe.com^','||example.com^']);
  const list=await blocks.list();assert.equal(list.items[0].managed,true);assert.equal(list.otherRulesCount,2);
  assert.equal((await db.audit())[0].status,'confirmed');
});
test('exact one-occurrence removal preserves variants and reports external remaining blocks',async t=>{
  const {blocks,rules}=await fixture(t,{rules:['||example.com^','||example.com^','example.com','||other.com^'],external:true});
  await assert.rejects(blocks.remove('example.com','||other.com^',{id:1,name:'Admin'}));
  const result=await blocks.remove('example.com','||example.com^',{id:1,name:'Admin'});
  assert.equal(result.confirmed,true);assert.equal(result.stillBlocked,true);
  assert.deepEqual(rules(),['||example.com^','example.com','||other.com^']);
});
test('ambiguous HTTP timeout reconciles saved rules instead of retrying mutation',async t=>{
  const {blocks,db,writes}=await fixture(t,{timeout:true});
  const result=await blocks.add('example.com',{id:1,name:'Admin'});
  assert.equal(result.confirmed,true);assert.equal(writes(),1);assert.equal((await db.audit())[0].status,'confirmed');
});
test('rejects unsafe domains/complex rules and caches read failures truthfully',async t=>{
  const {blocks,state}=await fixture(t,{rules:['||example.com^$client=10.0.0.1','||other.com^']});
  for(const domain of ['http://example.com','*.example.com','example.com\n||evil.com^','localhost','127.0.0.1'])await assert.rejects(blocks.add(domain,{id:1,name:'Admin'}));
  assert.equal((await blocks.list()).items.length,1);
  state.offline=true;const cached=await blocks.list();assert.equal(cached.items[0].domain,'other.com');assert.equal(cached.stale,true);assert.ok(cached.error);
});
test('native rule edits observed before write are preserved',async t=>{
  const {blocks,rules}=await fixture(t,{rules:['! original'],onRead:({rules,reads})=>reads===2?[...rules,'||native.com^']:rules});
  assert.equal((await blocks.add('example.com',{id:1,name:'Admin'})).confirmed,true);
  assert.deepEqual(rules(),['! original','||native.com^','||example.com^']);
});
test('pending audit survives service recreation and reconciles when check_host recovers',async t=>{
  const {blocks,db,resolver,state}=await fixture(t);state.checkDown=true;
  assert.equal((await blocks.add('example.com',{id:1,name:'Admin'})).confirmed,false);assert.equal((await db.audit())[0].status,'pending');
  state.checkDown=false;const {createBlocks}=await import('../server/blocks.mjs');
  const recreated=createBlocks({db,resolver,pollIntervalMs:5,convergenceTimeoutMs:30});
  assert.equal((await recreated.list()).items[0].managed,true);assert.equal((await db.audit())[0].status,'confirmed');
});
test('unconfirmed filter effects remain pending; rejected writes are audited as failed',async t=>{
  const delayed=await fixture(t,{delay:99999});
  assert.equal((await delayed.blocks.add('example.com',{id:1,name:'Admin'})).confirmed,false);assert.equal((await delayed.db.audit())[0].status,'pending');
  const rejected=await fixture(t,{failWrite:true});await assert.rejects(rejected.blocks.add('example.com',{id:1,name:'Admin'}));assert.equal((await rejected.db.audit())[0].status,'failed');
});
test('identical duplicate rules do not invent individual authorship after external edits or removal',async t=>{
  const {blocks,resolver}=await fixture(t);await blocks.add('example.com',{id:1,name:'Admin'});
  await resolver.setRules(['||example.com^','||example.com^']);
  assert.equal((await blocks.list()).items.every(row=>!row.managed&&row.createdBy===null),true);
  await blocks.remove('example.com','||example.com^',{id:1,name:'Admin'});
  assert.equal((await blocks.list()).items[0].managed,false);
});
test('unresolved same-domain attempts prevent repeated or opposite writes until reconciled',async t=>{
  const {blocks,state,writes,rules}=await fixture(t,{rules:['||example.com^','||example.com^']});state.checkDown=true;
  assert.equal((await blocks.remove('example.com','||example.com^',{id:1,name:'Admin'})).confirmed,false);
  await assert.rejects(blocks.remove('example.com','||example.com^',{id:1,name:'Admin'}),error=>error.status===409);
  await assert.rejects(blocks.add('example.com',{id:1,name:'Admin'}),error=>error.status===409);
  assert.equal(writes(),1);assert.deepEqual(rules(),['||example.com^']);
});
