import test from 'node:test';
import assert from 'node:assert/strict';
import { generate } from 'otplib';
import { fixture, activate, password } from './auth-fixture.mjs';

test('review: revoking sessions also invalidates outstanding login challenges', async t => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  const login = await request('/login', { username: 'admin', password });
  assert.equal(login.status, 200);
  assert.equal((await request('/users/1/revoke', {})).status, 200);
  db.sql.prepare('UPDATE users SET mfa_step=-1').run();
  const result = await request('/auth/verify', { challengeToken: login.data.challengeToken, code: await generate({ secret: account.secret }) });
  assert.equal(result.status, 401);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions').get().n, 0);
});

test('review: concurrent TOTP use grants only one session', async t => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  await request('/logout', {});
  db.sql.prepare('UPDATE users SET mfa_step=-1').run();
  const one = await request('/login', { username: 'admin', password });
  const two = await request('/login', { username: 'admin', password });
  const code = await generate({ secret: account.secret });
  const results = await Promise.all([one, two].map(r => request('/auth/verify', { challengeToken: r.data.challengeToken, code })));
  assert.deepEqual(results.map(r => r.status).sort(), [200, 401]);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions').get().n, 1);
});

test('review: disabled account cannot complete an outstanding MFA challenge', async t => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  await request('/logout', {});
  const login = await request('/login', { username: 'admin', password });
  db.sql.prepare("UPDATE users SET status='disabled', auth_version=auth_version+1").run();
  const result = await request('/auth/verify', { challengeToken: login.data.challengeToken, code: await generate({ secret: account.secret }) });
  assert.equal(result.status, 401);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions').get().n, 0);
});

test('review: recovery invalidates the old MFA and all earlier challenges', async t => {
  const { request, db } = await fixture(t);
  const account = await activate(request);
  await request('/logout', {});
  const login = await request('/login', { username: 'admin', password });
  const recovered = await request('/auth/recover', { username: 'admin', password, code: account.recoveryCodes[0] });
  assert.equal(recovered.status, 200);
  assert.equal((await request('/login', { username: 'admin', password })).status, 401);
  assert.equal((await request('/auth/verify', { challengeToken: login.data.challengeToken, code: await generate({ secret: account.secret }) })).status, 401);
  assert.equal(db.sql.prepare('SELECT mfa_secret FROM users').get().mfa_secret, null);
});

test('review: reset token cannot activate or enroll and concurrent reset consumes it once', async t => {
  const { request, db } = await fixture(t);
  await activate(request);
  const { data } = await request('/users/1/reset', {});
  assert.equal((await request('/auth/activate', { token: data.token, password })).status, 401);
  assert.equal((await request('/auth/enroll', { challengeToken: data.token, code: '123456' })).status, 401);
  const mfa = db.sql.prepare('SELECT mfa_secret FROM users').get().mfa_secret;
  const results = await Promise.all([1, 2].map(i => request('/auth/reset', { token: data.token, password: `new fixture secret ${i} 79283` })));
  assert.deepEqual(results.map(r => r.status).sort(), [200, 401]);
  assert.equal(db.sql.prepare('SELECT mfa_secret FROM users').get().mfa_secret, mfa);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions').get().n, 0);
});

test('review: absolute expiry wins over fresh activity and stale strong auth denies account creation', async t => {
  const { request, db } = await fixture(t);
  await activate(request);
  db.sql.prepare('UPDATE sessions SET strong_at=?').run(Date.now() - 6 * 60000);
  assert.equal((await request('/users', { name: 'Denied User', username: 'denied', role: 'viewer' })).status, 403);
  db.sql.prepare('UPDATE sessions SET expires_at=?, activity_at=?').run(Date.now() - 1, Date.now());
  assert.equal((await request('/clients')).status, 401);
  assert.equal((await request('/auth/activity', {})).status, 401);
});
