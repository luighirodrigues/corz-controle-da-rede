import test from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase } from '../server/db.mjs';
import { createTestDatabase } from './postgres-fixture.mjs';
import { activate, fixture, password } from './auth-fixture.mjs';

// Brasilia = UTC-3 (fixed). 2026-11-05 12:00 in Brasilia is 15:00Z.
const now = new Date('2026-11-06T20:00:00Z');
const ANA = '10.0.0.1';
let sequence = 0;
const at = (iso, domain, extra = {}) => {
  const timeMs = Date.parse(iso);
  return { identity: `a${sequence}`, occurrence: sequence++, preciseTime: iso, timeMs, domain, hostname: extra.hostname ?? domain, client: ANA, clientName: null, blocked: false, reason: 'NotFilteredNotFound', ...extra };
};
const load = async (t, rows) => { const db = openDatabase(await createTestDatabase(t)); await db.importPage(rows, { offset: 0, completed: true }); return db; };
const day = (db, extra = {}) => db.clientDay({ client: ANA, date: '2026-11-05', ...extra }, now);
const activity = (db, extra = {}) => db.clientActivity({ client: ANA, range: 'custom', from: '2026-11-04', to: '2026-11-06', ...extra }, now);

test('insights with a client counts only that user (donuts and heatmap)', async (t) => {
  const db = await load(t, [
    at('2026-11-05T15:00:00Z', 'ana.com'), at('2026-11-05T15:01:00Z', 'ana.com'),
    at('2026-11-05T15:00:00Z', 'bruno.com', { client: '10.0.0.2' }),
  ]);
  t.after(() => db.close());
  const result = await db.insights({ range: '7d', client: ANA }, now);
  assert.deepEqual(result.sites.items.map((item) => [item.domain, item.queries]), [['ana.com', 2]]);
  assert.equal(result.heatmap.reduce((sum, cell) => sum + cell.queries, 0), 2);
});

test('a 10 minute pause keeps the session, a 15 minute pause opens another', async (t) => {
  const db = await load(t, [
    at('2026-11-05T15:00:00Z', 'youtube.com'), // 12:00
    at('2026-11-05T15:15:00Z', 'youtube.com'), // 12:15 -> two empty 5-minute buckets (10 min) in between
    at('2026-11-05T15:35:00Z', 'youtube.com'), // 12:35 -> three empty buckets (15 min) in between
  ]);
  t.after(() => db.close());
  const result = await day(db);
  assert.deepEqual(result.general.map((block) => [block.start, block.end, block.queries]), [['12:00', '12:15', 2], ['12:35', '12:35', 1]]);
  assert.equal(result.summary.activeMinutes, 15); // 3 buckets x 5 min
  assert.deepEqual(result.sites[0].sessions.map((session) => [session.start, session.end, session.queries]), [['12:00', '12:15', 2], ['12:35', '12:35', 1]]);
  assert.deepEqual({ first: result.summary.first, last: result.summary.last, queries: result.summary.queries }, { first: '12:00', last: '12:35', queries: 3 });
});

test('hidden domains stay out of active time unless showHidden is set', async (t) => {
  const db = await load(t, [
    at('2026-11-05T15:00:00Z', 'youtube.com'),
    at('2026-11-05T16:00:00Z', 'apple.com', { hostname: 'x.apple.com' }),
    at('2026-11-05T16:00:00Z', 'fonts.googleapis.com'),
  ]);
  t.after(() => db.close());
  assert.equal((await day(db)).summary.activeMinutes, 5);
  assert.deepEqual((await day(db)).sites.map((site) => site.domain), ['youtube.com']);
  assert.equal((await activity(db)).summary.activeMinutes, 5);
  assert.equal((await day(db, { showHidden: '1' })).summary.activeMinutes, 10);
  assert.equal((await activity(db, { showHidden: '1' })).summary.activeMinutes, 10);
  assert.equal((await activity(db, { showHidden: '1' })).sites.length, 3);
});

test('days split at local midnight and days without use are listed', async (t) => {
  const db = await load(t, [
    at('2026-11-06T02:50:00Z', 'a.com'), // 23:50 on the 5th
    at('2026-11-06T03:10:00Z', 'a.com'), // 00:10 on the 6th
  ]);
  t.after(() => db.close());
  const result = await activity(db);
  assert.deepEqual(result.days.map((item) => item.date), ['2026-11-04', '2026-11-05', '2026-11-06']);
  assert.deepEqual(result.days[0], { date: '2026-11-04', first: null, last: null, activeMinutes: 0, queries: 0 });
  assert.deepEqual([result.days[1].first, result.days[1].last, result.days[1].activeMinutes], ['23:50', '23:50', 5]);
  assert.deepEqual([result.days[2].first, result.days[2].last], ['00:10', '00:10']);
  assert.deepEqual({ ...result.summary }, { queries: 2, blocked: 0, activeMinutes: 10, activeDays: 2, totalDays: 3, firstSeen: '2026-11-06T02:50:00.000Z', lastSeen: '2026-11-06T03:10:00.000Z' });
  assert.equal((await day(db)).summary.queries, 1);
});

test('Das/Até limits client-activity but client-day ignores it', async (t) => {
  const db = await load(t, [
    at('2026-11-05T11:00:00Z', 'a.com'), // 08:00
    at('2026-11-05T15:10:00Z', 'a.com'), // 12:10
    at('2026-11-05T15:40:00Z', 'a.com'), // 12:40
    at('2026-11-05T22:00:00Z', 'a.com'), // 19:00
  ]);
  t.after(() => db.close());
  const limited = await activity(db, { hourFrom: '12:00', hourTo: '13:00' });
  const that = limited.days.find((item) => item.date === '2026-11-05');
  assert.deepEqual([that.first, that.last, that.activeMinutes, that.queries], ['12:10', '12:40', 10, 2]);
  assert.deepEqual(limited.window, { from: '12:00', to: '13:00' });
  const whole = await day(db, { hourFrom: '12:00', hourTo: '13:00' });
  assert.deepEqual([whole.summary.first, whole.summary.last, whole.summary.queries], ['08:00', '19:00', 4]);
});

test('each block lists its 3 busiest domains and sites are ranked by active time', async (t) => {
  const db = await load(t, [
    ...Array.from({ length: 5 }, () => at('2026-11-05T15:00:00Z', 'youtube.com')),
    ...Array.from({ length: 3 }, () => at('2026-11-05T15:01:00Z', 'googlevideo.com')),
    ...Array.from({ length: 2 }, () => at('2026-11-05T15:02:00Z', 'instagram.com')),
    at('2026-11-05T15:03:00Z', 'uol.com.br'),
    at('2026-11-05T15:05:00Z', 'uol.com.br'), // second bucket: uol.com.br has the most active time
  ]);
  t.after(() => db.close());
  const result = await day(db);
  assert.deepEqual(result.general[0].top, ['youtube.com', 'googlevideo.com', 'instagram.com']);
  assert.equal(result.sites[0].domain, 'uol.com.br');
  assert.equal(result.sites[0].activeMinutes, 10);
  assert.deepEqual({ ...result.others }, { domains: 0, activeMinutes: 0 });
  const many = await load(t, Array.from({ length: 7 }, (_, index) => at('2026-11-05T15:00:00Z', `site${index}.com`)));
  t.after(() => many.close());
  assert.equal((await day(many)).sites.length, 5);
  assert.deepEqual({ ...(await day(many)).others }, { domains: 2, activeMinutes: 5 });
});

test('a user without queries gets empty lists', async (t) => {
  const db = await load(t, []);
  t.after(() => db.close());
  const result = await activity(db);
  assert.equal(result.summary.firstSeen, null);
  assert.equal(result.summary.activeDays, 0);
  assert.equal(result.days.length, 3);
  assert.deepEqual(result.sites, []);
  const one = await day(db);
  assert.deepEqual([one.summary.first, one.summary.last, one.general, one.sites], [null, null, [], []]);
});

test('client and date are validated', async (t) => {
  const db = await load(t, []);
  t.after(() => db.close());
  for (const client of [undefined, '', 'x'.repeat(257), ['a', 'b']]) {
    await assert.rejects(db.clientActivity({ client, range: '7d' }, now), { status: 400, message: 'Cliente inválido.' });
    await assert.rejects(db.clientDay({ client, date: '2026-11-05' }, now), { status: 400, message: 'Cliente inválido.' });
  }
  for (const date of [undefined, '', '2026-13-01', '05/11/2026', ['2026-11-05']]) await assert.rejects(db.clientDay({ client: ANA, date }, now), { status: 400, message: 'Informe datas válidas.' });
  await assert.rejects(db.clientActivity({ client: ANA, range: '7d', hourFrom: '08:00' }, now), { status: 400, message: 'Faixa de horário inválida.' });
});

test('clients() reports lastSeen, null for devices only in the directory', async (t) => {
  const db = await load(t, [at('2026-11-05T15:00:00Z', 'a.com'), at('2026-11-05T16:00:00Z', 'a.com')]);
  t.after(() => db.close());
  await db.setState('clientDirectory', { '10.0.0.9': 'TV' });
  const items = await db.clients();
  assert.equal(items.find((item) => item.id === ANA).lastSeen, '2026-11-05T16:00:00.000Z');
  assert.deepEqual(items.find((item) => item.id === '10.0.0.9'), { id: '10.0.0.9', name: 'TV', alias: null, originalName: 'TV', queries: 0, lastSeen: null });
});

test('GET /api/client-activity and /api/client-day need a session and work for viewers', async (t) => {
  const { db, request } = await fixture(t, { repository: true });
  assert.equal((await request('/client-activity?client=10.0.0.1&range=7d')).status, 401);
  assert.equal((await request('/client-day?client=10.0.0.1&date=2026-11-05')).status, 401);
  await activate(request);
  const ms = Date.now() - 3600000;
  await db.importPage([{ identity: 'z', occurrence: 0, preciseTime: new Date(ms).toISOString(), timeMs: ms, domain: 'a.com', hostname: 'a.com', client: ANA, clientName: 'Ana', blocked: false, reason: 'NotFilteredNotFound' }], { offset: 0, completed: true });
  const today = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Sao_Paulo' }).format(new Date(ms));
  assert.equal((await request('/clients')).data.items[0].lastSeen, new Date(ms).toISOString());
  assert.equal((await request('/client-activity?range=7d')).status, 400);
  assert.equal((await request('/client-day?client=10.0.0.1&date=nope')).status, 400);
  const invite = await request('/users', { name: 'Reader', username: 'reader', role: 'viewer' });
  await request('/logout', {});
  assert.equal((await request('/auth/activate', { token: invite.data.token, password })).status, 200);
  const result = await request('/client-activity?client=10.0.0.1&range=7d');
  assert.equal(result.status, 200);
  assert.equal(result.data.summary.queries, 1);
  const dayResult = await request(`/client-day?client=10.0.0.1&date=${today}`);
  assert.equal(dayResult.status, 200);
  assert.equal(dayResult.data.summary.queries, 1);
});
