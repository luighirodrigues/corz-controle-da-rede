import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtempSync,rmSync} from 'node:fs';import {join} from 'node:path';import {tmpdir} from 'node:os';
const at='2026-10-22T12:00:00.';
const event=(name,ns='123456789',extra={})=>({time:`${at}${ns}Z`,client:'10.0.0.1',question:{name,type:'A',class:'IN'},reason:'NotFilteredNotFound',...extra});
async function fixture(t,handler,options={}) {
  const {openDatabase}=await import('../server/db.mjs');
  const {createSync}=await import('../server/sync.mjs');
  const {createAdGuard}=await import('../server/adguard.mjs');
  const db=openDatabase(options.dbPath??':memory:');
  const server=createServer(handler);server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
  const adguard=createAdGuard({adguardUrl:`http://127.0.0.1:${server.address().port}`,adguardUsername:'service',adguardPassword:'secret',requestTimeoutMs:200});
  const sync=createSync({db,adguard,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z'),...options});
  t.after(async()=>{await new Promise(r=>server.close(r));db.close();});return {db,sync,adguard};
}
function respond(res,body,status=200){res.writeHead(status,{'content-type':'application/json'});res.end(JSON.stringify(body));}
test('imports exact duplicates, nanosecond events, PSL grouping and infrastructure totals idempotently',async t=>{
  const rows=[event('www.exemplo.com.br'),event('www.exemplo.com.br'),event('api.exemplo.com.br','123456788',{reason:'FilteredBlackList'}),event('router.local','123456787')];
  const {db,sync}=await fixture(t,(req,res)=>{assert.equal(req.headers.authorization,`Basic ${Buffer.from('service:secret').toString('base64')}`);const url=new URL(req.url,'http://a');const offset=Number(url.searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();await sync.run();
  const view=db.overview({range:'24h'},new Date('2026-10-22T13:00:00Z'));
  assert.equal(view.totals.queries,4);assert.equal(view.totals.blocked,1);assert.equal(view.totals.domains,1);
  assert.equal(view.topDomains[0].domain,'exemplo.com.br');assert.equal(view.topDomains[0].queries,3);
  assert.equal(db.sql.prepare('SELECT COUNT(DISTINCT precise_time) AS n FROM queries').get().n,3);
  assert.equal(sync.status().complete,true);assert.equal(sync.status().importedCount,4);
});
test('partial failure restarts safely; no overlapping jobs; moving head retries without duplicate inflation',async t=>{
  let rows=[event('a.com'),event('b.com','123456788'),event('c.com','123456787')],failed=false,moved=false;
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));if(offset===2&&!failed){failed=true;respond(res,{error:'down'},503);return;}if(offset===2&&!moved){moved=true;rows.unshift(event('new.com','123456790'));}respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await assert.rejects(sync.run());assert.equal(sync.status().complete,false);assert.ok(sync.status().lastError);
  await Promise.all([sync.run(),sync.run()]);
  assert.equal(db.overview({range:'24h'},new Date('2026-10-22T13:00:00Z')).totals.queries,4);
  assert.equal(sync.status().complete,true);
});
test('non-progressing pagination is reported as a gap and cannot claim completeness',async t=>{
  const {sync}=await fixture(t,(_req,res)=>respond(res,{data:[event('a.com'),event('b.com')],oldest:`${at}123456789Z`}),{maxPages:4});
  await assert.rejects(sync.run());assert.equal(sync.status().complete,false);assert.ok(sync.status().gaps.length);
});
test('custom Sao Paulo inclusive dates, client filters and retention agree across aggregates',async t=>{
  const rows=[event('one.com','123456789'),event('two.com','123456788',{client:'10.0.0.2',time:'2026-10-23T02:59:59.999999999Z'}),event('later.com','123456787',{time:'2026-10-23T03:00:00Z'}),event('old.com','123456786',{time:'2025-01-01T00:00:00Z'})];
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();
  const filters={range:'custom',from:'2026-10-22',to:'2026-10-22'};
  assert.equal(db.overview(filters).totals.queries,2);
  assert.equal(db.domains({...filters,client:'10.0.0.2'}).items[0].domain,'two.com');
  assert.equal(db.domains({...filters,search:'one',page:'1',pageSize:'1'}).total,1);
  assert.equal(db.sql.prepare('SELECT COUNT(*) AS n FROM queries').get().n,3);
});
test('fixed nanosecond anchor excludes a continually moving live head and retains equal-time boundaries',async t=>{
  let live=0;const rows=[event('a.com','100000000'),event('b.com','100000000')];
  const {db,sync}=await fixture(t,(req,res)=>{if(!req.url.startsWith('/control/querylog')){respond(res,{});return;}live++;rows.unshift(event(`live${live}.com`,String(200000000+live)));const url=new URL(req.url,'http://a');const anchor=url.searchParams.get('older_than');const eligible=rows.filter(row=>!anchor||row.time<anchor);const offset=Number(url.searchParams.get('offset'));respond(res,{data:eligible.slice(offset,offset+2),oldest:eligible[offset+1]?.time??''});});
  await sync.run();assert.equal(sync.status().complete,true);assert.equal(db.coverage().importedCount,3);
});
test('incremental overlap catches new duplicate occurrences, persists watermark and includes cached zero-query client names',async t=>{
  const dir=mkdtempSync(join(tmpdir(),'corz-sync-'));let reopened;
  let rows=[event('now.com','123456789'),event('now.com','123456789'),event('older.com','123456788',{time:'2026-10-22T11:00:00Z'})],requestedOffsets=[];
  const {db,sync,adguard}=await fixture(t,(req,res)=>{if(req.url.startsWith('/control/clients')){respond(res,{clients:[{name:'Notebook',ids:['10.0.0.1']},{name:'Sem consultas',ids:['10.0.0.99']}],auto_clients:[{ip:'10.0.0.2',name:'Impressora'}]});return;}const url=new URL(req.url,'http://a');const offset=Number(url.searchParams.get('offset'));requestedOffsets.push(offset);respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{dbPath:join(dir,'sync.sqlite')});
  await sync.run();assert.equal(db.coverage().importedCount,3);
  rows=[event('new.com','123456790'),event('now.com','123456789'),event('now.com','123456789'),event('now.com','123456789'),...Array.from({length:8},(_,index)=>event(`old${index}.com`,'123456788',{time:'2026-10-22T11:00:00Z'}))];requestedOffsets=[];
  t.after(()=>{reopened?.close();rmSync(dir,{recursive:true,force:true});});
  const {openDatabase}=await import('../server/db.mjs');const {createSync}=await import('../server/sync.mjs');reopened=openDatabase(join(dir,'sync.sqlite'));
  const next=createSync({db:reopened,adguard,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z')});await next.run();
  assert.equal(reopened.coverage().importedCount,5);assert.ok(Math.max(...requestedOffsets)<=4,'incremental scan stops after overlap, before older history');
  assert.equal(reopened.clients().find(row=>row.id==='10.0.0.99').queries,0);assert.equal(reopened.clients().find(row=>row.id==='10.0.0.1').name,'Notebook');assert.ok(reopened.getState('sync').watermark);
});
test('bounded backfill resumes its durable verified anchored stage instead of repeatedly hitting the same page ceiling',async t=>{
  const rows=Array.from({length:7},(_,index)=>event(`d${index}.com`,String(123456789-index)));
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:2});
  await assert.rejects(sync.run());assert.equal(db.getState('syncCheckpoint').offset,4);assert.equal(db.coverage().importedCount,0);
  await sync.run();assert.equal(db.coverage().importedCount,7);assert.equal(sync.status().complete,true);
});
test('expanding retention triggers a full backfill instead of keeping the old incremental boundary',async t=>{
  const rows=[event('now.com'),event('older.com','123456788',{time:'2026-10-20T00:00:00Z'})];
  const {db,sync,adguard}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{retentionDays:1});
  await sync.run();assert.equal(db.coverage().importedCount,1);
  const {createSync}=await import('../server/sync.mjs');await createSync({db,adguard,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z')}).run();assert.equal(db.coverage().importedCount,2);
});
test('abandoned staging never reuses the old offset when a fresh head scan fails before its first page',async t=>{
  const original=Array.from({length:5},(_,index)=>event(`d${index}.com`,String(123456789-index)));let rows=original,failHead=false;
  const {db,sync}=await fixture(t,(req,res)=>{const url=new URL(req.url,'http://a');if(failHead&&!url.searchParams.has('older_than')){respond(res,{},503);return;}const offset=Number(url.searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:1});
  await assert.rejects(sync.run());rows=[event('new.com','123456790'),...original];failHead=true;await assert.rejects(sync.run());
  failHead=false;rows=original;for(let i=0;i<4&&!sync.status().complete;i++)await sync.run().catch(()=>{});
  assert.equal(sync.status().complete,true);assert.equal(db.coverage().importedCount,5);
});
test('resumed stage cannot reinsert queries that expired while backfill was paused',async t=>{
  let clock=new Date('2026-10-22T13:00:00Z');const rows=Array.from({length:3},(_,index)=>event(`d${index}.com`,String(123456789-index)));
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:1,retentionDays:1,now:()=>clock});
  await assert.rejects(sync.run());clock=new Date('2026-10-24T13:00:00Z');await sync.run();assert.equal(db.coverage().importedCount,0);
});
