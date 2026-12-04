import test from 'node:test';
import assert from 'node:assert/strict';
import { createTestDatabase } from './postgres-fixture.mjs';
import { openDatabase } from '../server/db.mjs';
import { buildServiceCatalog, matchService, validateHiddenDomains } from '../server/insights.mjs';
import { activate, fixture, password } from './auth-fixture.mjs';

// 2026-10-28 is a Wednesday. Brasilia = UTC-3.
const now = new Date('2026-10-28T20:00:00Z');
let sequence = 0;
const at = (iso, domain, extra = {}) => {
  const timeMs = Date.parse(iso);
  return { identity: `q${sequence}`, occurrence: sequence++, preciseTime: iso, timeMs, domain, hostname: extra.hostname ?? domain, client: '10.0.0.1', clientName: null, blocked: false, reason: 'NotFilteredNotFound', ...extra };
};
const load = async (t, rows) => { const db = openDatabase(await createTestDatabase(t)); await db.importPage(rows, { offset: 0, completed: true }); return db; };

test('hour window includes the start, excludes the end', async (t) => {
  const db = await load(t, [
    at('2026-10-28T10:59:00Z', 'before.com'), // 07:59
    at('2026-10-28T11:00:00Z', 'start.com'), // 08:00
    at('2026-10-28T14:29:00Z', 'inside.com'), // 11:29
    at('2026-10-28T14:30:00Z', 'end.com'), // 11:30
  ]);
  t.after(() => db.close());
  const result = await db.overview({ range: '24h', hourFrom: '08:00', hourTo: '11:30' }, now);
  assert.deepEqual(result.topDomains.map((row) => row.domain).sort(), ['inside.com', 'start.com']);
  assert.equal(result.totals.queries, 2);
  assert.deepEqual((await db.insights({ range: '24h', hourFrom: '08:00', hourTo: '11:30' }, now)).window, { from: '08:00', to: '11:30' });
  assert.equal((await db.insights({ range: '24h' }, now)).window, null);
});

test('hour window crossing midnight uses OR', async (t) => {
  const db = await load(t, [
    at('2026-10-28T01:00:00Z', 'a.com'), // 22:00 (27th)
    at('2026-10-28T04:59:00Z', 'b.com'), // 01:59
    at('2026-10-28T05:00:00Z', 'c.com'), // 02:00
    at('2026-10-28T15:00:00Z', 'd.com'), // 12:00
  ]);
  t.after(() => db.close());
  const result = await db.overview({ range: '24h', hourFrom: '22:00', hourTo: '02:00' }, now);
  assert.deepEqual(result.topDomains.map((row) => row.domain).sort(), ['a.com', 'b.com']);
});

test('hour window rejects invalid, partial and empty ranges', async (t) => {
  const db = await load(t, []);
  t.after(() => db.close());
  const bad = [{ hourFrom: '08:00' }, { hourTo: '11:30' }, { hourFrom: '8:00', hourTo: '11:30' }, { hourFrom: '24:00', hourTo: '11:30' }, { hourFrom: '08:60', hourTo: '11:30' }, { hourFrom: '08:00', hourTo: '08:00' }, { hourFrom: ['08:00'], hourTo: '09:00' }, { hourFrom: '08:00', hourTo: 'abc' }];
  for (const filters of bad) await assert.rejects(db.overview({ range: '24h', ...filters }, now), { status: 400, message: 'Faixa de horário inválida.' }, JSON.stringify(filters));
  await assert.doesNotReject(db.overview({ range: '24h', hourFrom: '', hourTo: '' }, now));
});

test('hidden domains leave the pie total and are reported; showHidden restores them', async (t) => {
  const db = await load(t, [
    ...Array.from({ length: 5 }, () => at('2026-10-28T15:00:00Z', 'fonts.googleapis.com', { hostname: 'fonts.googleapis.com' })),
    ...Array.from({ length: 3 }, () => at('2026-10-28T15:00:00Z', 'apple.com', { hostname: 'x.apple.com' })),
    ...Array.from({ length: 4 }, () => at('2026-10-28T15:00:00Z', 'globo.com')),
    at('2026-10-28T15:00:00Z', 'uol.com.br'),
    at('2026-10-28T15:00:00Z', null, { hostname: '1.0.0.10.in-addr.arpa' }),
  ]);
  t.after(() => db.close());
  const hidden = (await db.insights({ range: '24h' }, now)).sites;
  assert.deepEqual(hidden.items, [{ domain: 'globo.com', queries: 4 }, { domain: 'uol.com.br', queries: 1 }]);
  assert.equal(hidden.total, 5);
  assert.deepEqual(hidden.hidden, { queries: 8, domains: 2, applied: true });
  const all = (await db.insights({ range: '24h', showHidden: '1' }, now)).sites;
  assert.equal(all.total, 13);
  assert.equal(all.items[0].domain, 'fonts.googleapis.com');
  assert.equal(all.hidden.applied, false);
  await db.setHiddenDomains(['globo.com']);
  assert.equal((await db.insights({ range: '24h' }, now)).sites.items[0].domain, 'fonts.googleapis.com');
});

test('sites are capped to five with the remainder as others', async (t) => {
  const db = await load(t, ['a', 'b', 'c', 'd', 'e', 'f', 'g'].flatMap((name, index) => Array.from({ length: 10 - index }, () => at('2026-10-28T15:00:00Z', `${name}.com`))));
  t.after(() => db.close());
  const sites = (await db.insights({ range: '24h' }, now)).sites;
  assert.deepEqual(sites.items.map((row) => row.domain), ['a.com', 'b.com', 'c.com', 'd.com', 'e.com']);
  assert.equal(sites.others, 5 + 4);
  assert.equal(sites.total, sites.items.reduce((sum, row) => sum + row.queries, 0) + sites.others);
});

test('heatmap uses Brasilia weekday and hour and ignores the hour window', async (t) => {
  const db = await load(t, [
    at('2026-10-28T02:30:00Z', 'a.com'), // Tue 27th 23:30 BRT
    at('2026-10-28T03:00:00Z', 'a.com'), // Wed 00:00 BRT
    at('2026-10-28T15:10:00Z', 'a.com'), // Wed 12:10 BRT
    at('2026-10-28T15:50:00Z', 'a.com'), // Wed 12:50 BRT
  ]);
  t.after(() => db.close());
  const grid = async (filters) => (await db.insights({ range: '24h', ...filters }, now)).heatmap;
  assert.deepEqual(await grid(), [{ weekday: 2, hour: 23, queries: 1 }, { weekday: 3, hour: 0, queries: 1 }, { weekday: 3, hour: 12, queries: 2 }]);
  assert.deepEqual(await grid({ hourFrom: '12:00', hourTo: '13:00' }), await grid());
});

test('service catalog keeps only plain rules and links subdomains', () => {
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>').toString('base64');
  const catalog = buildServiceCatalog([
    { id: 'youtube', name: 'YouTube', icon_svg: svg, rules: ['||youtube.com^', '||googlevideo.com^'] },
    { id: 'netflix', name: 'Netflix', icon_svg: 'PHNjcmlwdD4=', rules: ['||netflix.com^', '||awsdns-*.com^', '||amazonaws.com^$dnstype=~CNAME', '@@||x.com^', '||sub.example.org^$important'] },
  ], '2026-11-05T00:00:00Z');
  assert.deepEqual(Object.keys(catalog.domains).sort(), ['googlevideo.com', 'netflix.com', 'youtube.com']);
  assert.equal(matchService('r4---sn.googlevideo.com', catalog).id, 'youtube');
  assert.equal(matchService('a.b.youtube.com', catalog).name, 'YouTube');
  assert.equal(matchService('amazonaws.com', catalog), null);
  assert.equal(matchService('com', catalog), null);
  assert.deepEqual(Object.keys(catalog.icons), ['youtube'], 'only valid svg icons are kept');
});

test('apps group by catalog service and report the identified share', async (t) => {
  const db = await load(t, [
    ...Array.from({ length: 6 }, () => at('2026-10-28T15:00:00Z', 'youtube.com', { hostname: 'www.youtube.com' })),
    ...Array.from({ length: 2 }, () => at('2026-10-28T15:00:00Z', 'googlevideo.com', { hostname: 'r1.googlevideo.com' })),
    ...Array.from({ length: 2 }, () => at('2026-10-28T15:00:00Z', 'netflix.com')),
    ...Array.from({ length: 10 }, () => at('2026-10-28T15:00:00Z', 'desconhecido.com')),
  ]);
  t.after(() => db.close());
  await db.setState('serviceCatalog', buildServiceCatalog([
    { id: 'youtube', name: 'YouTube', icon_svg: Buffer.from('<svg/>').toString('base64'), rules: ['||youtube.com^', '||googlevideo.com^'] },
    { id: 'netflix', name: 'Netflix', rules: ['||netflix.com^'] },
  ], 'x'));
  const apps = (await db.insights({ range: '24h' }, now)).apps;
  assert.deepEqual(apps.items.map((row) => [row.id, row.queries]), [['youtube', 8], ['netflix', 2]]);
  assert.match(apps.items[0].icon, /^data:image\/svg\+xml;base64,/);
  assert.equal(apps.items[1].icon, null);
  assert.equal(apps.identified, 10);
  assert.equal(apps.identifiedPct, 50);
});

test('devices resolve names like clients() and respect the window', async (t) => {
  const db = await load(t, [
    at('2026-10-28T15:00:00Z', 'a.com', { client: '10.0.0.1', clientName: 'ana-pc' }),
    at('2026-10-28T15:00:00Z', 'a.com', { client: '10.0.0.1', clientName: 'ana-pc', blocked: true }),
    at('2026-10-28T15:00:00Z', 'a.com', { client: '10.0.0.2' }),
    at('2026-10-28T10:00:00Z', 'a.com', { client: '10.0.0.2' }),
  ]);
  t.after(() => db.close());
  await db.setState('clientDirectory', { '10.0.0.2': 'TV' });
  assert.deepEqual((await db.insights({ range: '24h' }, now)).devices.map((d) => [d.id, d.name, d.queries, d.blocked]), [['10.0.0.1', 'ana-pc', 2, 1], ['10.0.0.2', 'TV', 2, 0]]);
  assert.deepEqual((await db.insights({ range: '24h', hourFrom: '12:00', hourTo: '13:00' }, now)).devices.map((d) => d.queries), [2, 1]);
});

const lat = (iso, domain, ms, extra = {}) => at(iso, domain, { elapsedMs: ms, cached: false, upstream: '8.8.8.8:53', ...extra });
test('latency averages only uncached unblocked answers and reports p95, cache and availability', async (t) => {
  const rows = [
    ...Array.from({ length: 100 }, (_, index) => lat('2026-10-28T15:00:00Z', 'a.com', index + 1)), // 1..100 ms
    lat('2026-10-28T15:00:00Z', 'a.com', 5000, { blocked: true }),
    ...Array.from({ length: 100 }, () => lat('2026-10-28T15:00:00Z', 'a.com', 0.1, { cached: true, upstream: null })),
    at('2026-10-28T15:00:00Z', 'a.com'), // no latency recorded
  ];
  const db = await load(t, rows);
  t.after(() => db.close());
  const result = await db.latency({ range: '24h' }, now);
  assert.equal(result.summary.avgMs, 50.5);
  assert.equal(result.summary.p95Ms, 96);
  assert.equal(result.summary.upstreamQueries, 100);
  assert.equal(result.summary.cachedPct, Math.round(1000 * 100 / 201) / 10);
  assert.equal(result.summary.avgAllMs, Math.round(100 * (5050 + 5000 + 10) / 201) / 100);
  assert.equal(result.availableFrom, '2026-10-28T15:00:00.000Z');
  assert.equal(result.upstreams.length, 1);
  assert.deepEqual(result.upstreams[0], { upstream: '8.8.8.8:53', avgMs: 50.5, queries: 100 });
  assert.equal(result.series.length, 24);
  assert.deepEqual(result.series.filter((point) => point.queries).map((point) => [point.time, point.avgMs, point.queries]), [['2026-10-28T15:00:00.000Z', 50.5, 100]]);
  assert.equal(result.series.find((point) => point.queries === 0).avgMs, null);
});

test('latency is empty-safe and slowDomains requires 20 uncached queries', async (t) => {
  const empty = openDatabase(await createTestDatabase(t));
  t.after(() => empty.close());
  const none = await empty.latency({ range: '24h' }, now);
  assert.deepEqual(none.summary, { avgMs: null, p95Ms: null, cachedPct: null, avgAllMs: null, upstreamQueries: 0 });
  assert.equal(none.availableFrom, null);
  const db = await load(t, [
    ...Array.from({ length: 20 }, () => lat('2026-10-28T15:00:00Z', 'slow.com', 200)),
    ...Array.from({ length: 19 }, () => lat('2026-10-28T15:00:00Z', 'few.com', 900)),
    ...Array.from({ length: 30 }, () => lat('2026-10-28T15:00:00Z', 'fast.com', 10)),
  ]);
  t.after(() => db.close());
  assert.deepEqual((await db.latency({ range: '24h' }, now)).slowDomains, [{ domain: 'slow.com', avgMs: 200, queries: 20 }, { domain: 'fast.com', avgMs: 10, queries: 30 }]);
  assert.deepEqual((await db.latency({ range: '24h', client: '10.9.9.9' }, now)).summary.upstreamQueries, 0);
});

test('hidden domain validation', () => {
  assert.deepEqual(validateHiddenDomains(['googleapis.com', 'apple.com']), ['googleapis.com', 'apple.com']);
  assert.deepEqual(validateHiddenDomains([]), []);
  for (const bad of [null, 'a.com', [1], ['Apple.com'], ['a.com', 'a.com'], ['localhost'], ['co.uk'], ['10.0.0.1'], ['http://a.com'], ['a.com/x'], [''], Array.from({ length: 201 }, (_, index) => `d${index}.com`)]) {
    assert.throws(() => validateHiddenDomains(bad), { status: 400 }, JSON.stringify(bad)?.slice(0, 60));
  }
});

test('HTTP: readers see insights, latency and hidden list; only admins edit; edits are audited', async (t) => {
  const { db, request } = await fixture(t, { repository: true });
  assert.equal((await request('/insights')).status, 401);
  assert.equal((await request('/latency')).status, 401);
  assert.equal((await request('/hidden-domains')).status, 401);
  await activate(request);
  const base = Date.now() - 3600000;
  await db.importPage([at(new Date(base).toISOString(), 'a.com', { elapsedMs: 12, cached: false, upstream: '8.8.8.8:53' })], { offset: 0, completed: true });

  const initial = await request('/hidden-domains');
  assert.equal(initial.status, 200);
  assert.ok(initial.data.items.includes('googleapis.com'));
  assert.equal((await request('/hidden-domains', { items: ['Bad.com'] }, 'PUT')).status, 400);
  assert.equal((await request('/hidden-domains', { items: ['a.com', 'a.com'] }, 'PUT')).status, 400);
  const saved = await request('/hidden-domains', { items: ['gstatic.com', 'icloud.com'] }, 'PUT');
  assert.equal(saved.status, 200);
  assert.deepEqual((await request('/hidden-domains')).data.items, ['gstatic.com', 'icloud.com']);
  const audit = (await db.query("SELECT actor,result FROM security_audit WHERE action='hidden.update'")).rows;
  assert.deepEqual(audit.map((row) => ({ ...row })), [{ actor: 1, result: 'success' }]);

  assert.equal((await request('/insights?range=24h&hourFrom=08:00')).status, 400);
  const insights = await request('/insights?range=24h&showHidden=1');
  assert.equal(insights.status, 200);
  assert.equal(insights.data.sites.items[0].domain, 'a.com');
  assert.equal((await request('/latency?range=24h')).data.summary.avgMs, 12);

  const invite = await request('/users', { name: 'Reader', username: 'reader', role: 'viewer' });
  await request('/logout', {});
  assert.equal((await request('/auth/activate', { token: invite.data.token, password })).status, 200);
  for (const route of ['/insights?range=24h', '/latency?range=24h', '/hidden-domains']) assert.equal((await request(route)).status, 200, route);
  assert.equal((await request('/insights?range=24h&showHidden=1')).status, 200);
  assert.equal((await request('/hidden-domains', { items: [] }, 'PUT')).status, 403);
  assert.deepEqual((await request('/hidden-domains')).data.items, ['gstatic.com', 'icloud.com']);
});
