import test from 'node:test';import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

const base={DATABASE_URL:'postgres://corz:senha-sintetica@127.0.0.1:5432/corz',MFA_KEY:Buffer.alloc(32,1).toString('base64'),RESOLVER_URL:'http://127.0.0.1:3000',RESOLVER_USERNAME:'service',RESOLVER_PASSWORD:'secret',SETUP_TOKEN:'a-very-long-install-token'};

test('config validates URLs, ranges, cookie transport and never defaults service credentials',async()=>{
  const {loadConfig}=await import('../server/config.mjs');
  const config=loadConfig(base);assert.equal(config.port,3080);assert.equal(config.retentionDays,90);assert.equal(config.host,'127.0.0.1');
  assert.equal(config.databaseUrl,base.DATABASE_URL);
  for(const change of [{PORT:'no'},{SYNC_INTERVAL_SECONDS:'0'},{RETENTION_DAYS:'0'},{APP_ORIGIN:'http://host/path'},{RESOLVER_URL:'file:///etc/passwd'},{COOKIE_SECURE:'true'},{SETUP_TOKEN:'short'},{SETUP_TOKEN:'x'.repeat(23)}])assert.throws(()=>loadConfig({...base,...change}));
  assert.equal(loadConfig({...base,APP_ORIGIN:'https://dns.example.com'}).cookieSecure,true);
  assert.throws(()=>loadConfig({...base,RESOLVER_PASSWORD:''}));
  assert.throws(()=>loadConfig({...base,SETUP_TOKEN:undefined}));
});

test('config reads DATABASE_URL_FILE and trims the secret',async()=>{
  const {loadConfig}=await import('../server/config.mjs');
  const dir=mkdtempSync(join(tmpdir(),'corz-config-'));
  try{
    const file=join(dir,'database_url');
    writeFileSync(file,'postgres://corz:senha-sintetica@127.0.0.1:5432/corz\n');
    const config=loadConfig({...base,DATABASE_URL:undefined,DATABASE_URL_FILE:file});
    assert.equal(config.databaseUrl,'postgres://corz:senha-sintetica@127.0.0.1:5432/corz');
  }finally{rmSync(dir,{recursive:true,force:true});}
});

test('config rejects missing or invalid DATABASE_URL without leaking it',async()=>{
  const {loadConfig}=await import('../server/config.mjs');
  for(const value of [undefined,'',0,'mysql://corz:senha-sintetica@db:3306/corz','http://corz:senha-sintetica@db:5432/corz','postgres:///corz','postgres://db']){
    assert.throws(()=>loadConfig({...base,DATABASE_URL:value}),(error)=>{
      assert.match(error.message,/DATABASE_URL/);
      assert.doesNotMatch(error.message,/senha-sintetica|mysql:|http:\/\/|postgres:\/\//);
      return true;
    });
  }
  assert.throws(()=>loadConfig({...base,DATABASE_URL:undefined,DATABASE_URL_FILE:join(tmpdir(),'corz-nao-existe',`${Date.now()}.url`)}),(error)=>{
    assert.match(error.message,/DATABASE_URL_FILE/);
    assert.doesNotMatch(error.message,/corz-nao-existe/);
    return true;
  });
});

test('config rejects a panel database URL with only the user changed',async()=>{
  const {testDatabaseUrl}=await import('./postgres-fixture.mjs');
  const panel='postgres://corz:senha-sintetica@db.interno:5432/corz';
  assert.throws(()=>testDatabaseUrl({TEST_DATABASE_URL:'postgres://outro:senha-sintetica@db.interno:5432/corz',DATABASE_URL:panel}),(error)=>{
    assert.match(error.message,/banco do painel/);
    assert.doesNotMatch(error.message,/senha-sintetica/);
    return true;
  });
  assert.throws(()=>testDatabaseUrl({}),/TEST_DATABASE_URL/);
});

test('fixture compares the canonical server instead of the URL spelling',async()=>{
  const {testDatabaseUrl}=await import('./postgres-fixture.mjs');
  const {databaseIdentity,sameDatabase}=await import('../server/database-url.mjs');
  const panel='postgres://corz:senha-sintetica@localhost:5432/corz';
  for(const testUrl of [
    'postgres://outro:senha-sintetica@127.0.0.1:5432/corz',
    'postgres://outro:senha-sintetica@localhost.:5432/corz',
    'postgres://outro:senha-sintetica@[::1]:5432/corz',
  ])assert.throws(()=>testDatabaseUrl({TEST_DATABASE_URL:testUrl,DATABASE_URL:panel}),/banco do painel/,testUrl);
  assert.equal(testDatabaseUrl({TEST_DATABASE_URL:'postgres://t:p@127.0.0.1:5432/corz_test',DATABASE_URL:panel}),'postgres://t:p@127.0.0.1:5432/corz_test');
  assert.equal(databaseIdentity('postgres://u:p@LOCALHOST.:5432/db').host,'loopback');
  assert.equal(sameDatabase('postgres://u:p@[::1]:5432/db','postgres://v:p@127.0.0.1:5432/db'),true);
  assert.equal(sameDatabase('postgres://u:p@127.0.0.1:5432/db','postgres://u:p@127.0.0.1:5433/db'),false);
});

test('fixture rejects URLs that redirect the pool through connection parameters',async()=>{
  const {testDatabaseUrl}=await import('./postgres-fixture.mjs');
  for(const testUrl of [
    'postgres://t:p@127.0.0.1:5432/corz_test?host=127.0.0.1',
    'postgres://t:p@127.0.0.1:5432/corz_test?dbname=corz',
  ])assert.throws(()=>testDatabaseUrl({TEST_DATABASE_URL:testUrl}),(error)=>{
    assert.match(error.message,/altera o alvo/);
    assert.doesNotMatch(error.message,/senha/);
    return true;
  },testUrl);
});

test('database plaintext requires an explicit mode and exact private host opt-in', async () => {
  const { loadConfig } = await import('../server/config.mjs');
  const { pgConnectionConfig, postgresProcessEnv } = await import('../server/database-url.mjs');
  const url = 'postgres://corz:senha-sintetica@advanced_corz-db:5432/corz?sslmode=disable';
  const privateHost = 'advanced_corz-db';

  assert.throws(() => pgConnectionConfig(url, { plaintextHost: '' }), /verify-full/);
  assert.throws(() => pgConnectionConfig(url, { plaintextHost: 'outro-db' }), /verify-full/);
  assert.throws(() => pgConnectionConfig(url.replace('?sslmode=disable', ''), { plaintextHost: privateHost }), /verify-full/);
  assert.throws(() => pgConnectionConfig(url.replace('disable', 'require'), { plaintextHost: privateHost }), /verify-full/);

  const config = loadConfig({ ...base, DATABASE_URL: url, DATABASE_PLAINTEXT_HOST: privateHost });
  assert.equal(config.databasePlaintextHost, privateHost);
  assert.equal(pgConnectionConfig(config.databaseUrl, { plaintextHost: config.databasePlaintextHost }).ssl, false);

  const previousHost = process.env.DATABASE_PLAINTEXT_HOST;
  try {
    process.env.DATABASE_PLAINTEXT_HOST = privateHost;
    assert.equal(postgresProcessEnv(url).PGSSLMODE, 'disable');
    assert.throws(() => postgresProcessEnv(url.replace(privateHost, 'outro-db')), /verify-full/);
    assert.throws(() => postgresProcessEnv(url + '&sslrootcert=/fake-ca.pem'), /certificados TLS/);
    assert.equal(pgConnectionConfig(url.replace('disable', 'verify-full')).ssl.rejectUnauthorized, true);
  } finally {
    if (previousHost === undefined) delete process.env.DATABASE_PLAINTEXT_HOST;
    else process.env.DATABASE_PLAINTEXT_HOST = previousHost;
  }
});

test('config validates ROUTER_MIKROTIK_BENCH_HOST only for development/test within management allowlist', async () => {
  const { loadConfig } = await import('../server/config.mjs');

  assert.equal(loadConfig(base).routerMikrotikBenchHost, null);
  assert.equal(loadConfig({ ...base, ROUTER_MIKROTIK_BENCH_HOST: '' }).routerMikrotikBenchHost, null);
  assert.equal(
    loadConfig({
      ...base,
      NODE_ENV: 'production',
      APP_ORIGIN: 'https://corz.interno.example',
      COOKIE_SECURE: 'true',
      RESOLVER_URL: 'https://resolver.interno.example',
      SETUP_TOKEN: undefined,
      ROUTER_MIKROTIK_BENCH_HOST: '',
    }).routerMikrotikBenchHost,
    null,
  );

  assert.throws(
    () =>
      loadConfig({
        ...base,
        NODE_ENV: 'production',
        APP_ORIGIN: 'https://corz.interno.example',
        COOKIE_SECURE: 'true',
        RESOLVER_URL: 'https://resolver.interno.example',
        SETUP_TOKEN: undefined,
        ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24',
        ROUTER_MIKROTIK_BENCH_HOST: '192.168.112.2',
      }),
    /ROUTER_MIKROTIK_BENCH_HOST/,
  );

  for (const bad of ['mikrotik.local', 'https://192.168.112.2', ' 192.168.112.2', '127.0.0.1', '169.254.1.1', '::1', 'fe80::1']) {
    assert.throws(
      () =>
        loadConfig({
          ...base,
          NODE_ENV: 'test',
          ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24,10.0.0.0/8,fd00:20::/48',
          ROUTER_MIKROTIK_BENCH_HOST: bad,
        }),
      /ROUTER_MIKROTIK_BENCH_HOST/,
      bad,
    );
  }

  assert.throws(
    () =>
      loadConfig({
        ...base,
        NODE_ENV: 'development',
        ROUTER_MANAGEMENT_CIDRS: '10.20.0.0/16',
        ROUTER_MIKROTIK_BENCH_HOST: '192.168.112.2',
      }),
    /ROUTER_MIKROTIK_BENCH_HOST/,
  );
  assert.throws(
    () =>
      loadConfig({
        ...base,
        NODE_ENV: 'test',
        ROUTER_MIKROTIK_BENCH_HOST: '192.168.112.2',
      }),
    /ROUTER_MIKROTIK_BENCH_HOST/,
  );

  const devCfg = loadConfig({
    ...base,
    NODE_ENV: 'development',
    ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24,fd00:20::/48',
    ROUTER_MIKROTIK_BENCH_HOST: '192.168.112.2',
  });
  assert.equal(devCfg.routerMikrotikBenchHost, '192.168.112.2');

  const testV6Cfg = loadConfig({
    ...base,
    NODE_ENV: 'test',
    ROUTER_MANAGEMENT_CIDRS: 'fd00:20::/48',
    ROUTER_MIKROTIK_BENCH_HOST: 'fd00:0020:0000:0000::2',
  });
  assert.equal(testV6Cfg.routerMikrotikBenchHost, 'fd00:20::2');
});

test('config allows a single conntrack bench host with production settings', async () => {
  const { loadConfig } = await import('../server/config.mjs');
  const production = {
    ...base,
    NODE_ENV: 'production',
    APP_ORIGIN: 'https://corz.interno.example',
    COOKIE_SECURE: 'true',
    RESOLVER_URL: 'https://resolver.interno.example',
    SETUP_TOKEN: undefined,
    ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24',
  };
  assert.equal(loadConfig(production).routerMikrotikConntrackBenchHost, null);
  assert.equal(
    loadConfig({ ...production, ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST: '192.168.112.2' })
      .routerMikrotikConntrackBenchHost,
    '192.168.112.2',
  );
  for (const invalid of ['192.168.113.2', '192.168.112.0/24', 'router.local', '127.0.0.1']) {
    assert.throws(
      () => loadConfig({ ...production, ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST: invalid }),
      /ROUTER_MIKROTIK_CONNTRACK_BENCH_HOST/,
    );
  }
});

test('config allows a NAT bench host with production settings and rejects combining it with the dev bench host', async () => {
  const { loadConfig } = await import('../server/config.mjs');
  const production = {
    ...base,
    NODE_ENV: 'production',
    APP_ORIGIN: 'https://corz.interno.example',
    COOKIE_SECURE: 'true',
    RESOLVER_URL: 'https://resolver.interno.example',
    SETUP_TOKEN: undefined,
    ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24',
  };
  assert.equal(loadConfig(production).routerMikrotikNatBenchHost, null);
  assert.equal(
    loadConfig({ ...production, ROUTER_MIKROTIK_NAT_BENCH_HOST: '192.168.112.2' })
      .routerMikrotikNatBenchHost,
    '192.168.112.2',
  );
  for (const invalid of ['192.168.113.2', '192.168.112.0/24', 'router.local', '127.0.0.1']) {
    assert.throws(
      () => loadConfig({ ...production, ROUTER_MIKROTIK_NAT_BENCH_HOST: invalid }),
      /ROUTER_MIKROTIK_NAT_BENCH_HOST/,
    );
  }
  assert.throws(
    () =>
      loadConfig({
        ...base,
        NODE_ENV: 'test',
        ROUTER_MANAGEMENT_CIDRS: '192.168.112.0/24',
        ROUTER_MIKROTIK_BENCH_HOST: '192.168.112.2',
        ROUTER_MIKROTIK_NAT_BENCH_HOST: '192.168.112.3',
      }),
    /Use apenas ROUTER_MIKROTIK_BENCH_HOST ou ROUTER_MIKROTIK_NAT_BENCH_HOST/,
  );
});

test('config aceita a bancada Huawei em produção, só com IP literal da rede de gerência', async () => {
  const { loadConfig } = await import('../server/config.mjs');
  const production = {
    ...base,
    NODE_ENV: 'production',
    APP_ORIGIN: 'https://corz.interno.example',
    COOKIE_SECURE: 'true',
    RESOLVER_URL: 'https://resolver.interno.example',
    SETUP_TOKEN: undefined,
    ROUTER_MANAGEMENT_CIDRS: '192.168.99.0/24',
  };
  const load = (value) => loadConfig({ ...production, ROUTER_HUAWEI_NAT_BENCH_HOST: value });
  assert.equal(loadConfig(production).routerHuaweiNatBenchHost, null);
  assert.equal(load('').routerHuaweiNatBenchHost, null);
  const enabled = load('192.168.99.177');
  assert.equal(enabled.routerHuaweiNatBenchHost, '192.168.99.177');
  assert.equal(enabled.routerMikrotikNatBenchHost, null);
  for (const invalid of ['192.168.100.177', '192.168.99.0/24', 'ar280.local', '127.0.0.1']) {
    assert.throws(() => load(invalid), /ROUTER_HUAWEI_NAT_BENCH_HOST/);
  }
});
