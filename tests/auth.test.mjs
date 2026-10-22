import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const origin = 'http://localhost:3080';
async function fixture(t, overrides={}) {
  const {openDatabase}=await import('../server/db.mjs');
  const {createApp}=await import('../server/app.mjs');
  const dir=mkdtempSync(join(tmpdir(),'corz-auth-'));
  const db=openDatabase(join(dir,'test.sqlite'));
  const config={appOrigin:origin,cookieSecure:false,setupToken:'test-token-with-enough-entropy',retentionDays:90,...overrides};
  const app=createApp({config,db,adguard:{status:async()=>({version:'test',protection_enabled:true})},sync:{status:()=>({}),run:async()=>{}},blocks:{list:async()=>({items:[],stale:false,otherRulesCount:0,error:null})}});
  const server=app.listen(0,'127.0.0.1'); await new Promise(r=>server.once('listening',r));
  let cookie='',csrf='';
  const request=async(path,{method='GET',body,token=csrf,withOrigin=true}={})=>{
    const headers={cookie}; if(withOrigin)headers.origin=origin;
    if(body!==undefined){headers['content-type']='application/json';}
    if(token)headers['x-csrf-token']=token;
    const res=await fetch(`http://127.0.0.1:${server.address().port}/api${path}`,{method,headers,body:body===undefined?undefined:JSON.stringify(body)});
    if(res.headers.get('set-cookie'))cookie=res.headers.get('set-cookie').split(';')[0];
    const data=await res.json(); if(data.csrfToken)csrf=data.csrfToken;
    return {status:res.status,data,headers:res.headers};
  };
  t.after(async()=>{await new Promise(r=>server.close(r));db.close();rmSync(dir,{recursive:true,force:true});});
  return {db,request,dir,server,url:`http://127.0.0.1:${server.address().port}`};
}
const account={name:'Administrador',username:'admin',password:'CorrectHorse123!'};
test('setup is token protected, closes permanently, and sets opaque secure session properties',async t=>{
  const {request,db}=await fixture(t);
  assert.equal((await request('/session')).data.setupRequired,true);
  assert.equal((await request('/setup',{method:'POST',body:{...account,token:'wrong'}})).status,403);
  const result=await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  assert.equal(result.status,200);assert.equal(result.data.user.role,'admin');assert.ok(result.data.csrfToken);
  assert.match(result.headers.get('set-cookie'),/HttpOnly/);assert.match(result.headers.get('set-cookie'),/SameSite=Strict/);
  assert.equal((await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}})).status,409);
  const stored=db.sql.prepare('SELECT password_hash FROM users').get().password_hash;
  assert.ok(!stored.includes(account.password)); assert.match(stored,/scrypt/);
  assert.equal((await request('/session')).data.user.username,'admin');
});
test('origin, JSON, CSRF and viewer authorization protect mutations',async t=>{
  const {request}=await fixture(t);
  assert.equal((await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'},withOrigin:false})).status,403);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  assert.equal((await request('/users',{method:'POST',token:'bad',body:{...account,username:'other',role:'viewer'}})).status,403);
  assert.equal((await request('/users',{method:'POST',body:{...account,password:'TenChars1!',username:'viewer',role:'viewer'}})).status,201);
  await request('/logout',{method:'POST',body:{}});
  assert.equal((await request('/login',{method:'POST',body:{username:'viewer',password:'bad'}})).status,401);
  await request('/login',{method:'POST',body:{username:'viewer',password:'TenChars1!'}});
  assert.equal((await request('/overview')).status,200);
  assert.equal((await request('/users')).status,403);
  assert.equal((await request('/sync',{method:'POST',body:{}})).status,403);
});
test('last admin and self deletion are protected; role updates revoke sessions',async t=>{
  const {request}=await fixture(t);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  assert.equal((await request('/users/1',{method:'DELETE'})).status,409);
  assert.equal((await request('/users/1',{method:'PATCH',body:{...account,role:'viewer'}})).status,409);
  const other=await request('/users',{method:'POST',body:{...account,username:'admin2',role:'admin'}});
  assert.equal(other.status,201);
  const result=await request('/users/1',{method:'PATCH',body:{...account,role:'viewer'}});
  assert.equal(result.status,200);
  assert.equal((await request('/session')).data.user,null);
});
test('login rate limit bounds brute force and database users persist after reopen',async t=>{
  const {request,db,dir}=await fixture(t);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  await request('/logout',{method:'POST',body:{}});
  for(let i=0;i<10;i++)assert.equal((await request('/login',{method:'POST',body:{username:'admin',password:'wrong'}})).status,401);
  assert.equal((await request('/login',{method:'POST',body:{username:'admin',password:'wrong'}})).status,429);
  assert.equal((await request('/LOGIN/',{method:'POST',body:{username:'admin',password:'wrong'}})).status,429);
  const {openDatabase}=await import('../server/db.mjs');
  const reopened=openDatabase(join(dir,'test.sqlite'));
  assert.equal(reopened.sql.prepare('SELECT username FROM users').get().username,'admin'); reopened.close();
  assert.equal(db.sql.prepare('SELECT COUNT(*) AS n FROM sessions').get().n,0);
});
test('password updates revoke another user session and blank password preserves the existing hash',async t=>{
  const {request,url,db}=await fixture(t);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  const created=await request('/users',{method:'POST',body:{...account,username:'reader',role:'viewer'}});
  const login=await fetch(`${url}/api/login`,{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({username:'reader',password:account.password})});
  assert.equal(login.status,200);const readerCookie=login.headers.get('set-cookie').split(';')[0];
  const before=db.sql.prepare('SELECT password_hash FROM users WHERE id=?').get(created.data.user.id).password_hash;
  assert.equal((await request(`/users/${created.data.user.id}`,{method:'PATCH',body:{...account,username:'reader',password:'',role:'viewer'}})).status,200);
  assert.equal(db.sql.prepare('SELECT password_hash FROM users WHERE id=?').get(created.data.user.id).password_hash,before);
  assert.equal((await(await fetch(`${url}/api/session`,{headers:{cookie:readerCookie}})).json()).user.username,'reader');
  assert.equal((await request(`/users/${created.data.user.id}`,{method:'PATCH',body:{...account,username:'reader',password:'Replacement123!',role:'viewer'}})).status,200);
  assert.equal((await(await fetch(`${url}/api/session`,{headers:{cookie:readerCookie}})).json()).user,null);
});
test('anonymous reads, malformed JSON, weak passwords and duplicate names fail safely',async t=>{
  const {request,url}=await fixture(t);
  assert.equal((await request('/overview')).status,401);
  const malformed=await fetch(`${url}/api/setup`,{method:'POST',headers:{origin,'content-type':'application/json'},body:'{"broken"'});assert.equal(malformed.status,400);
  assert.equal((await request('/setup',{method:'POST',body:{...account,password:'short',token:'test-token-with-enough-entropy'}})).status,400);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  assert.equal((await request('/users',{method:'POST',body:{...account,role:'viewer'}})).status,409);
  assert.equal((await request('/overview?range=custom&from=bad&to=2026-10-22')).status,400);
  assert.equal((await request('/overview?range=custom&from=2026-13-01&to=2026-10-22')).status,400);
  assert.equal((await request('/domains?pageSize=101')).status,400);
});
test('an old password login in flight cannot create a session after a concurrent password reset',async t=>{
  const {request,url,db,server}=await fixture(t);
  await request('/setup',{method:'POST',body:{...account,token:'test-token-with-enough-entropy'}});
  const created=await request('/users',{method:'POST',body:{...account,username:'reader',role:'viewer'}});
  const {hashPassword}=await import('../server/auth.mjs');const nextHash=await hashPassword('Replacement123!');let reset=false;
  server.on('request',req=>{if((req.originalUrl??req.url)==='/api/login')req.once('end',()=>setImmediate(()=>{db.tx(()=>{db.sql.prepare('UPDATE users SET password_hash=? WHERE id=?').run(nextHash,created.data.user.id);db.sql.prepare('DELETE FROM sessions WHERE user_id=?').run(created.data.user.id);});reset=true;}));});
  const result=await fetch(`${url}/api/login`,{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({username:'reader',password:account.password})});
  assert.equal(reset,true);assert.equal(result.status,401);assert.equal(db.sql.prepare('SELECT COUNT(*) n FROM sessions WHERE user_id=?').get(created.data.user.id).n,0);
});
