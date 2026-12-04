import test from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase } from '../server/db.mjs';
import { createTestDatabase } from './postgres-fixture.mjs';
import { activate, fixture } from './auth-fixture.mjs';

const now = new Date('2026-10-28T15:00:00Z');
const hour = 3600000;
let sequence = 0;
const row = (domain, client, agoMs, extra = {}) => {
  const timeMs = now.getTime() - agoMs;
  return { identity: `q${sequence}`, occurrence: sequence++, preciseTime: new Date(timeMs).toISOString(), timeMs, domain, hostname: domain, client, clientName: null, blocked: false, reason: 'NotFilteredNotFound', ...extra };
};
async function seeded(t) {
  const db = openDatabase(await createTestDatabase(t));
  await db.importPage([
    row('youtube.com', '192.168.112.20', hour, { clientName: 'ana-pc' }),
    row('youtube.com', '192.168.112.20', 2 * hour, { clientName: 'ana-pc' }),
    row('youtube.com', '192.168.112.20', 3 * hour, { clientName: 'ana-pc' }),
    row('youtube.com', '192.168.112.31', 5 * hour),
    row('youtube.com', '192.168.112.31', 6 * hour, { blocked: true, reason: 'FilteredBlackList' }),
    row('youtube.com', '192.168.112.40', 10 * 86400000),
    row('globo.com', '192.168.112.40', hour),
    row('globo.com', '192.168.112.20', 2 * hour),
  ], { offset: 0, completed: true });
  await db.setState('clientDirectory', { '192.168.112.31': 'TV Sala' });
  return db;
}

test('siteClients groups devices by site with counts, blocked totals and last access', async (t) => {
  const db = await seeded(t);
  t.after(() => db.close());
  const result = await db.siteClients({ domain: 'youtube.com', range: '7d' }, now);
  assert.equal(result.domain, 'youtube.com');
  assert.deepEqual(result.items.map((item) => [item.id, item.queries, item.blocked]), [['192.168.112.20', 3, 0], ['192.168.112.31', 2, 1]]);
  assert.equal(result.items[0].lastSeen, new Date(now.getTime() - hour).toISOString());
  assert.equal(result.items[1].lastSeen, new Date(now.getTime() - 5 * hour).toISOString());
  assert.deepEqual({ ...result.totals }, { queries: 5, blocked: 1, clients: 2 });
  assert.equal(result.period.to, now.toISOString());
});

test('siteClients respects the period and ignores the client filter', async (t) => {
  const db = await seeded(t);
  t.after(() => db.close());
  assert.deepEqual((await db.siteClients({ domain: 'youtube.com', range: '30d' }, now)).items.map((item) => item.id), ['192.168.112.20', '192.168.112.31', '192.168.112.40']);
  assert.equal((await db.siteClients({ domain: 'youtube.com', range: '24h' }, now)).items.length, 2);
  assert.equal((await db.siteClients({ domain: 'youtube.com', range: '7d' }, now)).items.some((item) => item.id === '192.168.112.40'), false);
  assert.equal((await db.siteClients({ domain: 'youtube.com', range: '30d', client: '192.168.112.31' }, now)).items.length, 3);
  assert.deepEqual((await db.siteClients({ domain: 'sem-consulta.com', range: '7d' }, now)).items, []);
});

test('siteClients resolves names from the directory, then the query log, then the id', async (t) => {
  const db = await seeded(t);
  t.after(() => db.close());
  const names = Object.fromEntries((await db.siteClients({ domain: 'youtube.com', range: '30d' }, now)).items.map((item) => [item.id, item.name]));
  assert.deepEqual(names, { '192.168.112.20': 'ana-pc', '192.168.112.31': 'TV Sala', '192.168.112.40': '192.168.112.40' });
});

test('siteClients rejects a missing, empty, uppercase or oversized site', async (t) => {
  const db = await seeded(t);
  t.after(() => db.close());
  for (const domain of [undefined, '', 'YouTube.com', ['a.com'], 'a'.repeat(254)]) {
    await assert.rejects(db.siteClients({ domain, range: '7d' }, now), { status: 400, message: 'Site inválido.' });
  }
  await assert.doesNotReject(db.siteClients({ domain: 'a'.repeat(253), range: '7d' }, now));
});

// HTTP coverage with real auth/session is ported with the auth wave; it depends on the repository contract being available to auth.
test('GET /api/site-clients requires a session and exposes the block state', async (t) => {
  const { db, request } = await fixture(t, { repository: true });
  assert.equal((await request('/site-clients?domain=youtube.com')).status, 401);
  await activate(request);
  const ms = Date.now();
  await db.importPage([{ identity: 'x', occurrence: 0, preciseTime: new Date(ms - hour).toISOString(), timeMs: ms - hour, domain: 'youtube.com', hostname: 'youtube.com', client: '10.0.0.1', clientName: 'Ana', blocked: true, reason: 'FilteredBlackList' }], { offset: 0, completed: true });
  const ok = await request('/site-clients?domain=youtube.com&range=7d');
  assert.equal(ok.status, 200);
  assert.equal(ok.data.items[0].name, 'Ana');
  assert.equal(ok.data.totals.blocked, 1);
  assert.equal(ok.data.isBlocked, false);
  assert.equal((await request('/site-clients?range=7d')).status, 400);
});
