import test from 'node:test';import assert from 'node:assert/strict';import {createServer} from 'node:http';import {createResolver} from '../server/resolver.mjs';
test('resolvedor DNS aborts streaming bodies above configured byte cap',async t=>{
 const server=createServer((_req,res)=>{res.writeHead(200);res.end(' '.repeat(2048));});server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));t.after(()=>new Promise(r=>server.close(r)));
 const api=createResolver({resolverUrl:`http://127.0.0.1:${server.address().port}`,resolverUsername:'fixture',resolverPassword:'fixture',maxResponseBytes:1024});
 await assert.rejects(api.request('status'),/limite/);api.close();
});

for(const scenario of ['slow','truncated','invalid-json','redirect'])test(`resolvedor DNS fails closed for ${scenario} response`,async t=>{
 const server=createServer((_req,res)=>{
   if(scenario==='slow'){res.writeHead(200);res.write('{');return;}
   if(scenario==='truncated'){res.writeHead(200,{'content-length':'10000'});res.end('{"data":[]');return;}
   if(scenario==='redirect'){res.writeHead(302,{location:'https://external.invalid/'});res.end();return;}
   res.end('not-json');
 });server.listen(0,'127.0.0.1');await new Promise(r=>server.once('listening',r));
 const api=createResolver({resolverUrl:`http://127.0.0.1:${server.address().port}`,resolverUsername:'fixture',resolverPassword:'fixture',requestTimeoutMs:100});
 t.after(async()=>{api.close();server.closeAllConnections();await new Promise(r=>server.close(r));});
 await assert.rejects(api.request('status'),error=>error.status===502);
});
