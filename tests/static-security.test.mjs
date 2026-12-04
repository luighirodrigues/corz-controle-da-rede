import test from 'node:test';
import assert from 'node:assert/strict';
import {loadConfig} from '../server/config.mjs';
import {startServer} from '../server/index.mjs';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync} from 'node:fs';import {tmpdir} from 'node:os';import {join} from 'node:path';import {createServer} from 'node:http';
import {createTestDatabase,testDatabaseUrl} from './postgres-fixture.mjs';
const env={DATABASE_URL:'postgres://fixture:fixture@127.0.0.1:5432/fixture',RESOLVER_URL:'https://dns.internal',RESOLVER_USERNAME:'fixture',RESOLVER_PASSWORD:'fixture',SETUP_TOKEN:'fixture-install-token-long',MFA_KEY:Buffer.alloc(32,1).toString('base64')};
const databaseUrlFor=(schema)=>{const url=new URL(testDatabaseUrl());url.searchParams.set('options',`-c search_path=${schema}`);return url.toString();};
test('production rejects insecure browser and resolvedor DNS transport',()=>{
  assert.throws(()=>loadConfig({...env,NODE_ENV:'production'}),/HTTPS/);
  assert.throws(()=>loadConfig({...env,NODE_ENV:'production',APP_ORIGIN:'https://panel.internal',RESOLVER_URL:'http://192.0.2.1'}),/RESOLVER_URL/);
});
test('production accepts HTTP resolvedor DNS only with explicit opt-in and a literal private IP',()=>{
  const prod={...env,NODE_ENV:'production',APP_ORIGIN:'https://panel.internal'};
  for(const url of ['http://10.3.9.12:3000','http://172.16.0.1','http://192.168.1.2','http://100.64.0.7','http://[fd00::1]'])
    assert.equal(loadConfig({...prod,RESOLVER_URL:url,RESOLVER_PRIVATE_HTTP:'true'}).resolverUrl,url.replace(/\/$/,''));
  assert.throws(()=>loadConfig({...prod,RESOLVER_URL:'http://10.3.9.12:3000'}),/RESOLVER_URL/);
  for(const url of ['http://192.0.2.1','http://8.8.8.8','http://172.32.0.1','http://dns.internal','http://10.3.9.12.nip.io','http://[2001:db8::1]'])
    assert.throws(()=>loadConfig({...prod,RESOLVER_URL:url,RESOLVER_PRIVATE_HTTP:'true'}),/RESOLVER_URL/,url);
});
test('production refuses dev before opening any database',async()=>{
  await assert.rejects(startServer({dev:true,config:{nodeEnv:'production'}}),/dev/);
});
for(const dev of [false,true])test(`synthetic private fixtures are never served (${dev?'dev':'dist'})`,async(t)=>{
 const root=mkdtempSync(join(tmpdir(),'corz-static-'));mkdirSync(join(root,'data'));mkdirSync(join(root,'dist'));for(const name of ['data/test.sqlite','data/test.sqlite-wal','data/test.sqlite-shm','backup.bak','.env.fixture','.local-access.md'])writeFileSync(join(root,name),'PRIVATE FIXTURE');writeFileSync(join(root,'index.html'),'<html>fixture</html>');writeFileSync(join(root,'dist/index.html'),'<html>fixture</html>');
 // Legacy database files stay in the tree only to prove they are never served.
 const fixture=await createTestDatabase(t);
 const source=createServer((_req,res)=>{res.setHeader('content-type','application/json');res.end('{"data":[],"oldest":"","user_rules":[],"version":"fixture","protection_enabled":true}');});source.listen(0,'127.0.0.1');await new Promise(r=>source.once('listening',r));let running;
 try{running=await startServer({dev,sourceRoot:root,logger:{info(){},error(){}},config:{nodeEnv:'test',port:0,host:'127.0.0.1',appOrigin:'http://localhost:3080',cookieSecure:false,mfaKey:env.MFA_KEY,setupToken:env.SETUP_TOKEN,databaseUrl:databaseUrlFor(fixture.schema),resolverUrl:`http://127.0.0.1:${source.address().port}`,resolverUsername:'fixture',resolverPassword:'fixture',syncIntervalSeconds:30,retentionDays:90,requestTimeoutMs:200}});const base=`http://127.0.0.1:${running.server.address().port}`;for(const path of ['/data/test.sqlite','/data/test.sqlite-wal','/data/test.sqlite-shm','/backup.bak','/.env.fixture','/.local-access.md','/%2elocal-access.md','/%2564ata/test.sqlite','/@fs/'+join(root,'data/test.sqlite').replaceAll('\\','/')]){const res=await fetch(base+path);assert.ok([403,404].includes(res.status),`${path}: ${res.status}`);assert.ok(!(await res.text()).includes('PRIVATE FIXTURE'));}}finally{await running?.close();await new Promise(r=>source.close(r));rmSync(root,{recursive:true,force:true});}
});
