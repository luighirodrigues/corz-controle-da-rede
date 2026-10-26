import test from 'node:test';
import assert from 'node:assert/strict';
import { generate } from 'otplib';
import { fixture, password } from './auth-fixture.mjs';
import { migrateSecurity } from '../server/migrations/security.mjs';

async function setup(request) {
  const result = await request('/setup', { name: 'Review Admin', username: 'admin', password, token: 'fixture-setup-token-long-enough' });
  assert.equal(result.status, 200);
  assert.equal(result.data.user.mfaEnabled, false);
  return result;
}

test('review optional MFA: missing seed on enabled account never falls back to password', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  db.sql.prepare('UPDATE users SET mfa_enabled=1, mfa_secret=NULL').run();
  const login = await request('/login', { username: 'admin', password });
  assert.notEqual(login.status, 200);
  assert.equal(login.data.user, undefined);
  assert.equal((await request('/clients')).status, 401);
});

test('review optional MFA: enable challenge is isolated by purpose and owning account', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  const enable = await request('/auth/mfa/enable', { password });
  assert.equal(enable.status, 200);
  const challengeToken = enable.data.challengeToken;
  const code = await generate({ secret: enable.data.secret });
  assert.notEqual((await request('/auth/enroll', { challengeToken, code })).status, 200);
  const invite = await request('/users', { name: 'Review Reader', username: 'reader', role: 'viewer' });
  assert.equal(invite.status, 201);
  const activated = await request('/auth/activate', { token: invite.data.token, password });
  assert.equal(activated.status, 200);
  assert.equal(activated.data.user.username, 'reader');
  assert.notEqual((await request('/auth/mfa/confirm', { challengeToken, code })).status, 200);
  assert.equal(db.sql.prepare('SELECT mfa_enabled FROM users WHERE username=?').get('admin').mfa_enabled, 0);
  assert.equal(db.sql.prepare('SELECT mfa_enabled FROM users WHERE username=?').get('reader').mfa_enabled, 0);
});

test('review optional MFA: confirming concurrent enrollment creates only one replacement session', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  const enable = await request('/auth/mfa/enable', { password });
  const body = { challengeToken: enable.data.challengeToken, code: await generate({ secret: enable.data.secret }) };
  const results = await Promise.all([request('/auth/mfa/confirm', body), request('/auth/mfa/confirm', body)]);
  assert.equal(results.filter(result => result.status === 200).length, 1);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions').get().n, 1);
  assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM recovery_codes').get().n, 10);
});

test('review optional MFA: admin cannot activate an unredeemed invitation using generic account edit', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  const invite = await request('/users', { name: 'Pending Reader', username: 'pending-reader', role: 'viewer' });
  assert.equal(invite.status, 201);
  const changed = await request(`/users/${invite.data.user.id}`, { name: 'Pending Reader', username: 'pending-reader', role: 'viewer', status: 'active', mfaEnabled: false }, 'PATCH');
  assert.notEqual(changed.status, 200);
  assert.equal(db.sql.prepare('SELECT status FROM users WHERE id=?').get(invite.data.user.id).status, 'pending');
});

test('review optional MFA: migration preserves fail-closed behavior of legacy active accounts with missing seed', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  db.sql.exec('ALTER TABLE users DROP COLUMN mfa_enabled; PRAGMA user_version=1; DELETE FROM sessions;');
  db.sql.exec("INSERT INTO users(name,username,password_hash,role,created_at,status) SELECT 'Disabled legacy','disabled-legacy',password_hash,'viewer',created_at,'disabled' FROM users LIMIT 1;");
  migrateSecurity(db.sql);
  migrateSecurity(db.sql);
  assert.equal(db.sql.prepare('SELECT mfa_enabled FROM users').get().mfa_enabled, 1);
  assert.equal(db.sql.prepare("SELECT mfa_enabled FROM users WHERE username='disabled-legacy'").get().mfa_enabled, 1);
  assert.notEqual((await request('/login', { username: 'admin', password })).status, 200);
  assert.equal((await request('/clients')).status, 401);
});

test('review optional MFA: enabling revokes old cookie; disabling revokes pending login and recovery material', async t => {
  const { request, db, server } = await fixture(t);
  const first = await setup(request);
  const oldCookie = first.headers.get('set-cookie').split(';')[0];
  const enable = await request('/auth/mfa/enable', { password });
  const code = await generate({ secret: enable.data.secret });
  const confirmed = await request('/auth/mfa/confirm', { challengeToken: enable.data.challengeToken, code });
  assert.equal(confirmed.status, 200);
  const oldAccess = await fetch(`http://127.0.0.1:${server.address().port}/api/clients`, { headers: { cookie: oldCookie } });
  assert.equal(oldAccess.status, 401);
  const pendingLogin = await request('/login', { username: 'admin', password });
  assert.ok(pendingLogin.data.challengeToken);
  assert.equal(pendingLogin.data.user, undefined);
  db.sql.prepare('UPDATE users SET mfa_step=-1').run();
  assert.equal((await request('/auth/mfa/disable', { password, code })).status, 200);
  assert.equal((await request('/auth/verify', { challengeToken: pendingLogin.data.challengeToken, code })).status, 401);
  assert.equal((await request('/auth/recover', { username: 'admin', password, code: confirmed.data.recoveryCodes[0] })).status, 401);
  assert.equal((await request('/login', { username: 'admin', password })).data.user.mfaEnabled, false);
});

test('review optional MFA: password reset without MFA preserves policy and never authenticates', async t => {
  const { request, db } = await fixture(t);
  await setup(request);
  const reset = await request('/users/1/reset', {});
  const result = await request('/auth/reset', { token: reset.data.token, password: 'a different review password 78365' });
  assert.equal(result.status, 200);
  assert.equal(result.data.user, undefined);
  assert.equal((await request('/clients')).status, 401);
  assert.equal(db.sql.prepare('SELECT mfa_enabled FROM users').get().mfa_enabled, 0);
  assert.equal((await request('/login', { username: 'admin', password: 'a different review password 78365' })).data.user.mfaEnabled, false);
});
