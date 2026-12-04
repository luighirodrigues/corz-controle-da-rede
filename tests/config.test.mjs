import test from 'node:test';import assert from 'node:assert/strict';
test('config validates URLs, ranges, cookie transport and never defaults service credentials',async()=>{
  const {loadConfig}=await import('../server/config.mjs');
  const env={MFA_KEY:Buffer.alloc(32,1).toString('base64'),RESOLVER_URL:'http://127.0.0.1:3000',RESOLVER_USERNAME:'service',RESOLVER_PASSWORD:'secret',SETUP_TOKEN:'a-very-long-install-token'};
  const config=loadConfig(env);assert.equal(config.port,3080);assert.equal(config.retentionDays,90);assert.equal(config.host,'127.0.0.1');
  for(const change of [{PORT:'no'},{SYNC_INTERVAL_SECONDS:'0'},{RETENTION_DAYS:'0'},{APP_ORIGIN:'http://host/path'},{RESOLVER_URL:'file:///etc/passwd'},{COOKIE_SECURE:'true'},{SETUP_TOKEN:'short'},{SETUP_TOKEN:'x'.repeat(23)}])assert.throws(()=>loadConfig({...env,...change}));
  assert.equal(loadConfig({...env,APP_ORIGIN:'https://dns.example.com'}).cookieSecure,true);
  assert.throws(()=>loadConfig({...env,RESOLVER_PASSWORD:''}));
  assert.throws(()=>loadConfig({...env,SETUP_TOKEN:undefined}));
});
