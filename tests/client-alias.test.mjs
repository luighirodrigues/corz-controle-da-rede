import test from 'node:test';
import assert from 'node:assert/strict';
import { openDatabase } from '../server/db.mjs';
import { fixture, activate, password } from './auth-fixture.mjs';

const now = new Date('2026-11-10T20:00:00Z');
const ANA = '10.0.0.1';
let sequence = 0;
const at = (iso, domain, extra = {}) => {
  const timeMs = Date.parse(iso);
  return { identity: `n${sequence}`, occurrence: sequence++, preciseTime: iso, timeMs, domain, hostname: extra.hostname ?? domain, client: ANA, clientName: null, blocked: false, reason: 'NotFilteredNotFound', ...extra };
};
const load = (rows) => { const db = openDatabase(':memory:'); db.importPage(rows, { offset: 0, completed: true }); return db; };
const row = (db, id = ANA) => db.clients().find((item) => item.id === id);

test('alias beats the resolver directory and client_name in clients(), siteClients() and insights().devices; removing restores', (t) => {
  const db = load([at('2026-11-10T15:00:00Z', 'a.com', { clientName: 'ana-pc' }), at('2026-11-10T15:01:00Z', 'a.com', { clientName: 'ana-pc' })]);
  t.after(() => db.close());
  const names = () => [row(db).name, db.siteClients({ range: '24h', domain: 'a.com' }, now).items[0].name, db.insights({ range: '24h' }, now).devices[0].name];
  assert.deepEqual(names(), ['ana-pc', 'ana-pc', 'ana-pc']);
  db.setState('clientDirectory', { [ANA]: 'Ana do resolvedor' });
  assert.deepEqual(names(), Array(3).fill('Ana do resolvedor'));
  assert.deepEqual(db.setClientAlias(ANA, 'Ana'), { client: ANA, alias: 'Ana' });
  assert.deepEqual(names(), ['Ana', 'Ana', 'Ana']);
  assert.deepEqual(db.setClientAlias(ANA, ''), { client: ANA, alias: null });
  assert.deepEqual(names(), Array(3).fill('Ana do resolvedor'));
  db.setClientAlias(ANA, 'Ana');
  db.setState('clientDirectory', {});
  assert.deepEqual(db.setClientAlias(ANA, null), { client: ANA, alias: null });
  assert.deepEqual(names(), ['ana-pc', 'ana-pc', 'ana-pc']);
  assert.deepEqual(db.getState('clientAliases'), {});
});

test('clients() exposes alias and originalName, and lists aliased IPs without queries', (t) => {
  const db = load([at('2026-11-10T15:00:00Z', 'a.com', { clientName: 'ana-pc' }), at('2026-11-10T15:00:00Z', 'b.com', { client: '10.0.0.2' })]);
  t.after(() => db.close());
  db.setState('clientDirectory', { '10.0.0.9': 'TV' });
  assert.deepEqual(row(db), { id: ANA, name: 'ana-pc', alias: null, originalName: 'ana-pc', queries: 1, lastSeen: '2026-11-10T15:00:00.000Z' });
  assert.deepEqual(row(db, '10.0.0.2'), { id: '10.0.0.2', name: '10.0.0.2', alias: null, originalName: null, queries: 1, lastSeen: '2026-11-10T15:00:00.000Z' });
  db.setClientAlias(ANA, 'Ana');
  db.setClientAlias('10.0.0.9', 'Sala'); // directory only
  assert.deepEqual(row(db), { id: ANA, name: 'Ana', alias: 'Ana', originalName: 'ana-pc', queries: 1, lastSeen: '2026-11-10T15:00:00.000Z' });
  assert.deepEqual(row(db, '10.0.0.9'), { id: '10.0.0.9', name: 'Sala', alias: 'Sala', originalName: 'TV', queries: 0, lastSeen: null });
  // An alias whose IP is in neither queries nor directory any more (retention) still appears and can be removed.
  db.setState('clientDirectory', {});
  assert.deepEqual(row(db, '10.0.0.9'), { id: '10.0.0.9', name: 'Sala', alias: 'Sala', originalName: null, queries: 0, lastSeen: null });
  assert.deepEqual(db.setClientAlias('10.0.0.9', ''), { client: '10.0.0.9', alias: null });
  assert.equal(row(db, '10.0.0.9'), undefined);
});

test('client ids that look like Object.prototype keys do not leak as aliases', (t) => {
  const db = load([at('2026-11-10T15:00:00Z', 'a.com', { client: 'constructor' }), at('2026-11-10T15:00:00Z', 'a.com', { client: '__proto__' })]);
  t.after(() => db.close());
  assert.equal(row(db, 'constructor').name, 'constructor');
  assert.equal(row(db, 'constructor').alias, null);
  db.setClientAlias('__proto__', 'Proto');
  assert.equal(row(db, '__proto__').name, 'Proto');
  assert.equal(row(db, 'constructor').name, 'constructor');
});

test('alias is trimmed, spaces collapsed, and invalid values are rejected', (t) => {
  const db = load([at('2026-11-10T15:00:00Z', 'a.com')]);
  t.after(() => db.close());
  assert.equal(db.setClientAlias(ANA, '  TV   da \t sala  ').alias, 'TV da sala');
  assert.equal(db.setClientAlias(ANA, '   ').alias, null);
  assert.equal(db.setClientAlias(ANA, 'x'.repeat(64)).alias, 'x'.repeat(64));
  assert.equal([...db.setClientAlias(ANA, 'ã'.repeat(64)).alias].length, 64);
  db.setClientAlias(ANA, 'Antes');
  for (const name of ['x'.repeat(65), 'a\u0000b', 'a\u0007b', 'a\u202Eb', 'a\u200Bb', 7, {}, ['a'], true, undefined]) assert.throws(() => db.setClientAlias(ANA, name), { status: 400 }, String(name));
  assert.throws(() => db.setClientAlias(ANA, 'x'.repeat(65)), { message: 'O nome pode ter no máximo 64 caracteres.' });
  assert.throws(() => db.setClientAlias(ANA, 'a\u202Eb'), { message: 'O nome tem caracteres não permitidos.' });
  assert.throws(() => db.setClientAlias(ANA, 7), { message: 'Informe um nome válido.' });
  assert.equal(row(db).alias, 'Antes'); // rejected values change nothing
  for (const client of [undefined, '', 'x'.repeat(257), 7, ['a'], '10.9.9.9']) assert.throws(() => db.setClientAlias(client, 'Ana'), { status: 400, message: 'Dispositivo não encontrado.' }, String(client));
});

test('limit of 2000 aliases; replacing or removing still works at the limit', (t) => {
  const db = load([at('2026-11-10T15:00:00Z', 'a.com')]);
  t.after(() => db.close());
  const many = {};
  for (let index = 0; index < 1999; index++) many[`192.168.${Math.floor(index / 250)}.${index % 250}`] = `n${index}`;
  db.setState('clientAliases', many);
  db.setState('clientDirectory', { '10.0.0.77': 'x' });
  assert.equal(db.setClientAlias(ANA, 'Ana').alias, 'Ana'); // the 2000th
  assert.throws(() => db.setClientAlias('10.0.0.77', 'Extra'), { status: 400, message: 'Limite de 2000 nomes atingido.' });
  assert.equal(db.setClientAlias(ANA, 'Ana 2').alias, 'Ana 2');
  assert.equal(db.setClientAlias(ANA, '').alias, null);
  assert.equal(db.setClientAlias('10.0.0.77', 'Extra').alias, 'Extra');
});

test('PUT /api/client-alias: 401 without session, admin saves and is audited, viewer gets 403 but sees the name', async (t) => {
  const { db, request } = await fixture(t);
  assert.equal((await request('/client-alias', { client: ANA, name: 'Ana' }, 'PUT')).status, 401);
  await activate(request);
  const ms = Date.now() - 3600000;
  db.importPage([{ identity: 'z', occurrence: 0, preciseTime: new Date(ms).toISOString(), timeMs: ms, domain: 'a.com', hostname: 'a.com', client: ANA, clientName: 'ana-pc', blocked: false, reason: 'NotFilteredNotFound' }], { offset: 0, completed: true });
  assert.equal((await request('/client-alias', { client: '10.9.9.9', name: 'Ana' }, 'PUT')).status, 400);
  assert.equal((await request('/client-alias', { client: ANA, name: 'a\u202Eb' }, 'PUT')).status, 400);
  assert.equal((await request('/client-alias', { client: ANA }, 'PUT')).status, 400);
  assert.equal(db.sql.prepare("SELECT COUNT(*) n FROM security_audit WHERE action='client.alias'").get().n, 0);
  const saved = await request('/client-alias', { client: ANA, name: '  Ana  ' }, 'PUT');
  assert.equal(saved.status, 200);
  assert.deepEqual(saved.data, { client: ANA, alias: 'Ana' });
  const audit = db.sql.prepare("SELECT actor,target,result FROM security_audit WHERE action='client.alias'").all();
  assert.deepEqual(audit.map((entry) => ({ ...entry })), [{ actor: 1, target: null, result: 'success' }]);
  const item = (await request('/clients')).data.items[0];
  assert.deepEqual({ name: item.name, alias: item.alias, originalName: item.originalName }, { name: 'Ana', alias: 'Ana', originalName: 'ana-pc' });
  assert.equal((await request('/insights?range=24h')).data.devices[0].name, 'Ana');

  const invite = await request('/users', { name: 'Reader', username: 'reader', role: 'viewer' });
  await request('/logout', {});
  assert.equal((await request('/auth/activate', { token: invite.data.token, password })).status, 200);
  assert.equal((await request('/client-alias', { client: ANA, name: 'Outro' }, 'PUT')).status, 403);
  assert.equal((await request('/clients')).data.items[0].name, 'Ana');
  assert.equal(db.sql.prepare("SELECT COUNT(*) n FROM security_audit WHERE action='client.alias'").get().n, 1);
});
