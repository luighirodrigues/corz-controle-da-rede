import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {createTestDatabase} from './postgres-fixture.mjs';
const at='2026-10-22T12:00:00.';
const event=(name,ns='123456789',extra={})=>({time:`${at}${ns}Z`,client:'10.0.0.1',question:{name,type:'A',class:'IN'},reason:'NotFilteredNotFound',...extra});
async function fixture(t,handler,options={}) {
  const {openDatabase}=await import('../server/db.mjs');
  const {createSync}=await import('../server/sync.mjs');
  const {createResolver}=await import('../server/resolver.mjs');
  const {instrument,...syncOptions}=options;
  const postgres=await createTestDatabase(t);
  const db=openDatabase(instrument?instrument(postgres):postgres);
  const server=createServer(handler);server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
  const resolver=createResolver({resolverUrl:`http://127.0.0.1:${server.address().port}`,resolverUsername:'service',resolverPassword:'secret',requestTimeoutMs:200});
  const sync=createSync({db,resolver,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z'),...syncOptions});
  t.after(async()=>{await new Promise(r=>server.close(r));await db.close();});return {db,sync,resolver};
}
function respond(res,body,status=200){res.writeHead(status,{'content-type':'application/json'});res.end(JSON.stringify(body));}
test('imports exact duplicates, nanosecond events, PSL grouping and infrastructure totals idempotently',async t=>{
  const rows=[event('www.exemplo.com.br'),event('www.exemplo.com.br'),event('api.exemplo.com.br','123456788',{reason:'FilteredBlackList'}),event('router.local','123456787')];
  const {db,sync}=await fixture(t,(req,res)=>{assert.equal(req.headers.authorization,`Basic ${Buffer.from('service:secret').toString('base64')}`);const url=new URL(req.url,'http://a');const offset=Number(url.searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();await sync.run();
  const view=await db.overview({range:'24h'},new Date('2026-10-22T13:00:00Z'));
  assert.equal(view.totals.queries,4);assert.equal(view.totals.blocked,1);assert.equal(view.totals.domains,1);
  assert.equal(view.topDomains[0].domain,'exemplo.com.br');assert.equal(view.topDomains[0].queries,3);
  assert.equal(Number((await db.query('SELECT COUNT(DISTINCT precise_time) AS n FROM queries')).rows[0].n),3);
  assert.equal((await sync.status()).complete,true);assert.equal((await sync.status()).importedCount,4);
});
test('a large page numbers distinct identities with one grouped staging query and skips empty pages',async t=>{
  const rows=Array.from({length:12},(_,index)=>event(`h${index}.com`,String(123456789-index)));
  let stagingQueries=0;
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+12),oldest:rows[offset+1]?.time??''});},{pageSize:12,instrument:postgres=>({...postgres,query:(text,params)=>{if(text.includes("FROM sync_staging WHERE payload ->> 'identity' = ANY"))stagingQueries++;return postgres.query(text,params);}})});
  assert.deepEqual(await db.stageOccurrences([]),new Map(),'empty page does not query staging');
  await sync.run();
  assert.equal((await db.coverage()).importedCount,12);
  assert.equal(stagingQueries,1,'one grouped count for all identities of the page');
});
test('repeated identities keep contiguous occurrences across staged pages and checkpoint resume',async t=>{
  const rows=[event('a.com','123456789'),event('a.com','123456789'),event('b.com','123456788'),event('b.com','123456788'),event('a.com','123456789')];
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:2});
  await assert.rejects(sync.run());assert.equal((await db.getState('syncCheckpoint')).offset,4);
  await sync.run();
  const groups=(await db.query('SELECT hostname,COUNT(*) n,MIN(occurrence) lo,MAX(occurrence) hi,COUNT(DISTINCT occurrence) uniq FROM queries GROUP BY hostname ORDER BY hostname')).rows;
  assert.deepEqual(groups.map(row=>({hostname:row.hostname,n:Number(row.n),lo:Number(row.lo),hi:Number(row.hi),uniq:Number(row.uniq)})),[
    {hostname:'a.com',n:3,lo:1,hi:3,uniq:3},
    {hostname:'b.com',n:2,lo:1,hi:2,uniq:2}]);
  assert.equal((await sync.status()).complete,true);
});
test('partial failure restarts safely; no overlapping jobs; moving head retries without duplicate inflation',async t=>{
  let rows=[event('a.com'),event('b.com','123456788'),event('c.com','123456787')],failed=false,moved=false;
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));if(offset===2&&!failed){failed=true;respond(res,{error:'down'},503);return;}if(offset===2&&!moved){moved=true;rows.unshift(event('new.com','123456790'));}respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await assert.rejects(sync.run());assert.equal((await sync.status()).complete,false);assert.ok((await sync.status()).lastError);
  await Promise.all([sync.run(),sync.run()]);
  assert.equal((await db.overview({range:'24h'},new Date('2026-10-22T13:00:00Z'))).totals.queries,4);
  assert.equal((await sync.status()).complete,true);
});
test('retention failures reach lastError and gaps while rethrowing the original error',async t=>{
  const {db,sync}=await fixture(t,(_req,res)=>respond(res,{data:[],oldest:''}));
  db.retain=async()=>{throw new Error('retention store offline');};
  await assert.rejects(sync.run(),/retention store offline/);
  const status=await sync.status();
  assert.equal(status.complete,false);
  assert.equal(status.lastError,'A coleta não pôde ser concluída por um erro interno.');
  assert.ok(status.gaps.length);
});
test('a failing status write does not hide the original collection error',async t=>{
  const {db,sync}=await fixture(t,(_req,res)=>respond(res,{data:[],oldest:''}));
  db.setState=async()=>{throw new Error('status store offline');};
  await assert.rejects(sync.run(),/status store offline/);
  const status=await sync.status();
  assert.equal(status.complete,false);
  assert.equal(status.lastError,'A coleta não pôde ser concluída por um erro interno.');
  assert.ok(status.gaps.length);
});
test('non-progressing pagination is reported as a gap and cannot claim completeness',async t=>{
  const {sync}=await fixture(t,(_req,res)=>respond(res,{data:[event('a.com'),event('b.com')],oldest:`${at}123456789Z`}),{maxPages:4});
  await assert.rejects(sync.run());assert.equal((await sync.status()).complete,false);assert.ok((await sync.status()).gaps.length);
});
test('custom Sao Paulo inclusive dates, client filters and retention agree across aggregates',async t=>{
  const rows=[event('one.com','123456789'),event('two.com','123456788',{client:'10.0.0.2',time:'2026-10-23T02:59:59.999999999Z'}),event('later.com','123456787',{time:'2026-10-23T03:00:00Z'}),event('old.com','123456786',{time:'2025-01-01T00:00:00Z'})];
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();
  const filters={range:'custom',from:'2026-10-22',to:'2026-10-22'};
  assert.equal((await db.overview(filters)).totals.queries,2);
  assert.equal((await db.domains({...filters,client:'10.0.0.2'})).items[0].domain,'two.com');
  assert.equal((await db.domains({...filters,search:'one',page:'1',pageSize:'1'})).total,1);
  assert.equal(Number((await db.query('SELECT COUNT(*) AS n FROM queries')).rows[0].n),3);
});
test('fixed nanosecond anchor excludes a continually moving live head and retains equal-time boundaries',async t=>{
  let live=0;const rows=[event('a.com','100000000'),event('b.com','100000000')];
  const {db,sync}=await fixture(t,(req,res)=>{if(!req.url.startsWith('/control/querylog')){respond(res,{});return;}live++;rows.unshift(event(`live${live}.com`,String(200000000+live)));const url=new URL(req.url,'http://a');const anchor=url.searchParams.get('older_than');const eligible=rows.filter(row=>!anchor||row.time<anchor);const offset=Number(url.searchParams.get('offset'));respond(res,{data:eligible.slice(offset,offset+2),oldest:eligible[offset+1]?.time??''});});
  await sync.run();assert.equal((await sync.status()).complete,true);assert.equal((await db.coverage()).importedCount,3);
});
test('incremental overlap catches new duplicate occurrences, persists watermark and includes cached zero-query client names',async t=>{
  let rows=[event('now.com','123456789'),event('now.com','123456789'),event('older.com','123456788',{time:'2026-10-22T11:00:00Z'})],requestedOffsets=[];
  const {db,sync,resolver}=await fixture(t,(req,res)=>{if(req.url.startsWith('/control/clients')){respond(res,{clients:[{name:'Notebook',ids:['10.0.0.1']},{name:'Sem consultas',ids:['10.0.0.99']}],auto_clients:[{ip:'10.0.0.2',name:'Impressora'}]});return;}const url=new URL(req.url,'http://a');const offset=Number(url.searchParams.get('offset'));requestedOffsets.push(offset);respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();assert.equal((await db.coverage()).importedCount,3);
  rows=[event('new.com','123456790'),event('now.com','123456789'),event('now.com','123456789'),event('now.com','123456789'),...Array.from({length:8},(_,index)=>event(`old${index}.com`,'123456788',{time:'2026-10-22T11:00:00Z'}))];requestedOffsets=[];
  const {createSync}=await import('../server/sync.mjs');
  const next=createSync({db,resolver,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z')});await next.run();
  assert.equal((await db.coverage()).importedCount,5);assert.ok(Math.max(...requestedOffsets)<=4,'incremental scan stops after overlap, before older history');
  assert.equal((await db.clients()).find(row=>row.id==='10.0.0.99').queries,0);assert.equal((await db.clients()).find(row=>row.id==='10.0.0.1').name,'Notebook');assert.ok(await db.getState('sync').then(state=>state.watermark));
});
test('bounded backfill resumes its durable verified anchored stage instead of repeatedly hitting the same page ceiling',async t=>{
  const rows=Array.from({length:7},(_,index)=>event(`d${index}.com`,String(123456789-index)));
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:2});
  await assert.rejects(sync.run());assert.equal((await db.getState('syncCheckpoint')).offset,4);assert.equal((await db.coverage()).importedCount,0);
  await sync.run();assert.equal((await db.coverage()).importedCount,7);assert.equal((await sync.status()).complete,true);
});
test('expanding retention triggers a full backfill instead of keeping the old incremental boundary',async t=>{
  const rows=[event('now.com'),event('older.com','123456788',{time:'2026-10-20T00:00:00Z'})];
  const {db,sync,resolver}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{retentionDays:1});
  await sync.run();assert.equal((await db.coverage()).importedCount,1);
  const {createSync}=await import('../server/sync.mjs');await createSync({db,resolver,retentionDays:90,pageSize:2,now:()=>new Date('2026-10-22T13:00:00Z')}).run();assert.equal((await db.coverage()).importedCount,2);
});
test('abandoned staging never reuses the old offset when a fresh head scan fails before its first page',async t=>{
  const original=Array.from({length:5},(_,index)=>event(`d${index}.com`,String(123456789-index)));let rows=original,failHead=false;
  const {db,sync}=await fixture(t,(req,res)=>{const url=new URL(req.url,'http://a');if(failHead&&!url.searchParams.has('older_than')){respond(res,{},503);return;}const offset=Number(url.searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:1});
  await assert.rejects(sync.run());rows=[event('new.com','123456790'),...original];failHead=true;await assert.rejects(sync.run());
  failHead=false;rows=original;for(let i=0;i<4&&!(await sync.status()).complete;i++)await sync.run().catch(()=>{});
  assert.equal((await sync.status()).complete,true);assert.equal((await db.coverage()).importedCount,5);
});
test('resumed stage cannot reinsert queries that expired while backfill was paused',async t=>{
  let clock=new Date('2026-10-22T13:00:00Z');const rows=Array.from({length:3},(_,index)=>event(`d${index}.com`,String(123456789-index)));
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});},{maxPages:1,retentionDays:1,now:()=>clock});
  await assert.rejects(sync.run());clock=new Date('2026-10-24T13:00:00Z');await sync.run();assert.equal((await db.coverage()).importedCount,0);
});
const latencyRows=async db=>(await db.query('SELECT hostname,elapsed_ms e,cached c,upstream u FROM queries ORDER BY hostname')).rows;
test('stores elapsedMs, cached and upstream with strict validation',async t=>{
  const rows=[
    event('number.com','900000009',{elapsedMs:27.74,cached:false,upstream:'8.8.8.8:53'}),
    event('text.com','900000008',{elapsedMs:'12.5',cached:true,upstream:''}),
    event('missing.com','900000007'),
    event('invalid.com','900000006',{elapsedMs:'abc',cached:'yes',upstream:'x'.repeat(257)}),
    event('range.com','900000005',{elapsedMs:60001}),
    event('negative.com','900000004',{elapsedMs:-1}),
    event('blank.com','900000003',{elapsedMs:'  '})];
  const {db,sync}=await fixture(t,(req,res)=>{const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));respond(res,{data:rows.slice(offset,offset+2),oldest:rows[offset+1]?.time??''});});
  await sync.run();
  const by=Object.fromEntries((await latencyRows(db)).map(row=>[row.hostname,row]));
  assert.deepEqual(by['number.com'],{hostname:'number.com',e:27.74,c:0,u:'8.8.8.8:53'});
  assert.deepEqual(by['text.com'],{hostname:'text.com',e:12.5,c:1,u:null});
  for(const name of ['missing.com','invalid.com','range.com','negative.com','blank.com'])assert.deepEqual([by[name].e,by[name].c,by[name].u],[null,null,null],name);
});
test('writes fill missing latency on existing rows without duplicating or overwriting',async t=>{
  const {openDatabase}=await import('../server/db.mjs');const db=openDatabase(await createTestDatabase(t));t.after(()=>db.close());
  const row=(extra={})=>({identity:'id1',occurrence:1,preciseTime:'t',timeMs:1,domain:'a.com',hostname:'a.com',client:'c',clientName:null,blocked:false,reason:'x',...extra});
  assert.equal(await db.importPage([row()],{}),1);
  assert.equal(await db.importPage([row({elapsedMs:30,cached:false,upstream:'8.8.8.8:53'})],{}),0,'existing row is not counted as new');
  assert.deepEqual(await latencyRows(db),[{hostname:'a.com',e:30,c:0,u:'8.8.8.8:53'}]);
  assert.equal(await db.importPage([row({elapsedMs:99,cached:true,upstream:'z'})],{}),0);
  assert.deepEqual(await latencyRows(db),[{hostname:'a.com',e:30,c:0,u:'8.8.8.8:53'}],'existing latency is kept');
  assert.equal(Number((await db.query('SELECT COUNT(*) n FROM queries')).rows[0].n),1);
});
test('app catalog is fetched with the client directory at most daily and survives failures',async t=>{
  let clock=new Date('2026-10-22T13:00:00Z'),catalogRequests=0,catalogFails=false;
  const services={blocked_services:[{id:'youtube',name:'YouTube',rules:['||youtube.com^','||x-*.com^','||a.com^$important']}]};
  const {db,sync}=await fixture(t,(req,res)=>{
    if(req.url.startsWith('/control/blocked_services/all')){catalogRequests++;return catalogFails?respond(res,{error:'x'},503):respond(res,services);}
    const offset=Number(new URL(req.url,'http://a').searchParams.get('offset'));const rows=[event('a.com')];respond(res,{data:rows.slice(offset,offset+2),oldest:''});
  },{now:()=>clock});
  await sync.run();assert.equal(catalogRequests,1);
  const stored=await db.getState('serviceCatalog');assert.deepEqual(Object.keys(stored.domains),['youtube.com']);assert.equal(stored.catalogAt,clock.toISOString());
  clock=new Date(clock.getTime()+3600000);await sync.run();assert.equal(catalogRequests,1,'within 24h no new request');
  clock=new Date(clock.getTime()+86400000);catalogFails=true;await sync.run();assert.equal(catalogRequests,2);
  assert.deepEqual(Object.keys((await db.getState('serviceCatalog')).domains),['youtube.com'],'previous catalog kept on failure');
});
