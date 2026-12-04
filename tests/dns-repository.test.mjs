import test from 'node:test';
import assert from 'node:assert/strict';
import {openDatabase} from '../server/db.mjs';
import {createTestDatabase} from './postgres-fixture.mjs';

const now=new Date('2026-12-04T20:00:00Z');
const at=(iso,domain,extra={})=>{const timeMs=Date.parse(iso);return {identity:`t${sequence}`,occurrence:sequence++,preciseTime:iso,timeMs,domain,hostname:domain,client:'10.0.0.1',clientName:null,blocked:false,reason:'NotFilteredNotFound',...extra};};
let sequence=0;
const fixture=async t=>openDatabase(await createTestDatabase(t));

test('repository returns real numbers and camelCase aliases at the JSON boundary',async t=>{
  const db=await fixture(t);t.after(()=>db.close());
  await db.importPage([
    at('2026-12-04T15:00:00Z','a.com',{blocked:true}),
    at('2026-12-04T15:01:00Z','a.com'),
    at('2026-12-04T15:02:00Z','b.com',{client:'10.0.0.2'}),
  ],{offset:3,completed:true});
  const overview=await db.overview({range:'24h'},now);
  for(const key of ['queries','blocked','domains','clients'])assert.equal(typeof overview.totals[key],'number',key);
  assert.equal(typeof overview.topDomains[0].queries,'number');
  assert.equal(typeof overview.topDomains[0].blocked,'number');
  assert.match(overview.topDomains[0].lastSeen,/^\d{4}-\d{2}-\d{2}T/);
  const site=await db.siteClients({range:'24h',domain:'a.com'},now);
  for(const key of ['queries','blocked','clients'])assert.equal(typeof site.totals[key],'number',key);
  assert.equal(typeof site.items[0].queries,'number');
  const coverage=await db.coverage();
  assert.equal(typeof coverage.importedCount,'number');
  assert.equal(typeof coverage.oldestMs,'number');
  assert.equal(typeof coverage.latestMs,'number');
  assert.equal(typeof (await db.clients())[0].lastSeen,'string');
  assert.deepEqual(await db.getState('syncCheckpoint'),{offset:3,completed:true});
});

test('a failing import rolls back the queries and the checkpoint together',async t=>{
  const db=await fixture(t);t.after(()=>db.close());
  assert.equal(await db.importPage([at('2026-12-04T15:00:00Z','a.com')],{offset:1,completed:false}),1);
  const invalid={...at('2026-12-04T15:05:00Z','b.com'),occurrence:'not-an-integer'};
  await assert.rejects(db.importPage([invalid],{offset:2,completed:true}));
  assert.equal((await db.coverage()).importedCount,1);
  assert.deepEqual(await db.getState('syncCheckpoint'),{offset:1,completed:false});
});

test('staging is atomic: a failed page does not advance the checkpoint or leave rows behind',async t=>{
  const db=await fixture(t);t.after(()=>db.close());
  await db.beginStage();
  await db.stagePage([at('2026-12-04T15:00:00Z','a.com')],{offset:1,completed:false});
  // A checkpoint that cannot be serialized fails after the staged rows were sent,
  // so the transaction must roll the rows and the checkpoint back together.
  await assert.rejects(db.stagePage([at('2026-12-04T15:05:00Z','b.com')],{offset:2n,completed:false}));
  assert.equal((await db.query('SELECT COUNT(*)::int n FROM sync_staging')).rows[0].n,1);
  assert.deepEqual(await db.getState('syncCheckpoint'),{offset:1,completed:false});
  assert.equal(await db.commitStage({offset:1,completed:true},{lastSuccess:null,lastError:null,complete:true,gaps:[]},0),1);
  assert.equal((await db.query('SELECT COUNT(*)::int n FROM sync_staging')).rows[0].n,0);
  assert.equal((await db.coverage()).importedCount,1);
});
