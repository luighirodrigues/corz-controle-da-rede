import express from 'express';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {existsSync} from 'node:fs';
import {loadConfig} from './config.mjs';
import {openDatabase} from './db.mjs';
import {createPostgres} from './postgres.mjs';
import {assertSchemaCurrent} from './migrations/runner.mjs';
import {createResolver} from './resolver.mjs';
import {createSync} from './sync.mjs';
import {createBlocks} from './blocks.mjs';
import {createApp} from './app.mjs';
import {createRouterService} from './routers/routes.mjs';
import {createRouterOperations} from './routers/operations.mjs';
import {publicAssetPath} from './static-security.mjs';

export async function startServer({config=loadConfig(),dev=process.argv.includes('--dev'),logger=console,sourceRoot=process.cwd()}={}){
  if(dev&&config.nodeEnv==='production')throw new Error('production + --dev é proibido.');
  const postgres=createPostgres({
    databaseUrl:config.databaseUrl,
    options:config.databaseOptions,
    plaintextHost:config.databasePlaintextHost,
  }),db=openDatabase(postgres);
  let resolver=null,sync=null,blocks=null,routerService=null,routerOperations=null,app=null,vite=null,server=null,interval=null,reconcileInterval=null,closing=null;
  try{
    // A reachable database without the current migrations must not accept requests.
    await assertSchemaCurrent(db);
    resolver=createResolver(config);
    sync=createSync({db,resolver,retentionDays:config.retentionDays});
    blocks=createBlocks({db,resolver});
    routerService=createRouterService({db,config});
    routerOperations=createRouterOperations({db,routerService});
    await routerOperations.reconcileInterrupted();
    app=createApp({config,db,resolver,sync,blocks,routerService,routerOperations});
    app.use((req,res,next)=>publicAssetPath(req.path,{dev})?next():res.sendStatus(404));
    if(dev){const {createServer}=await import('vite');vite=await createServer({root:sourceRoot,server:{middlewareMode:true},appType:'spa'});app.use(vite.middlewares);}
    else{const dist=resolve(sourceRoot,'dist');app.use(express.static(dist,{index:false}));app.get(/^(?!\/api(?:\/|$)).*/,(req,res)=>{if(!existsSync(resolve(dist,'index.html')))return res.status(503).send('Interface não compilada. Execute npm run build.');res.sendFile(resolve(dist,'index.html'));});}
    server=app.listen(config.port,config.host);await new Promise((resolve,reject)=>{server.once('listening',resolve);server.once('error',reject);});
    const run=()=>sync.run().catch(()=>logger.error('Falha na sincronização. Consulte o estado no painel.'));
    run();interval=setInterval(run,config.syncIntervalSeconds*1000);interval.unref();
    // Operação de roteador órfã (finalização falhou, sessão do lock encerrada pelo PostgreSQL)
    // não espera o próximo reinício: a reconciliação também roda periodicamente.
    const reconcile=()=>routerOperations.reconcileInterrupted().catch(()=>logger.error('Falha na reconciliação de operações de roteador.'));
    reconcileInterval=setInterval(reconcile,(config.routerReconcileIntervalSeconds??60)*1000);reconcileInterval.unref();
    logger.info(`Painel Corz: ${config.appOrigin}`);
  }catch(error){
    if(interval)clearInterval(interval);
    if(reconcileInterval)clearInterval(reconcileInterval);
    await routerOperations?.close?.();
    resolver?.close();
    await sync?.close();
    await blocks?.close();
    await vite?.close();
    await db.close();
    throw error;
  }
  const close=()=>{if(closing)return closing;closing=(async()=>{
    clearInterval(interval);
    clearInterval(reconcileInterval);
    const stopped=new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
    const force=setTimeout(()=>server.closeAllConnections(),5000);force.unref();
    try{await stopped;}finally{
      clearTimeout(force);
      // Period jobs are drained before the pool closes; the resolver aborts any
      // call still pending so the queues can settle.
      resolver.close();
      await Promise.all([sync.close(),blocks.close(),routerOperations.close?.()]);
      await vite?.close();
      await db.close();
    }
  })();return closing;};
  return {app,server,db,resolver,sync,blocks,routerService,routerOperations,close};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{const running=await startServer();let stopping=false;const stop=()=>{if(stopping)return;stopping=true;running.close().catch(()=>{console.error('Falha ao encerrar o painel.');process.exitCode=1;});};process.once('SIGINT',stop);process.once('SIGTERM',stop);}catch(error){console.error(error.message?.startsWith('Configure ')||/^(NODE_ENV|APP_ORIGIN|RESOLVER_URL|PORT|HOST|COOKIE_SECURE|DATABASE_URL|SYNC_INTERVAL_SECONDS|RETENTION_DAYS|SETUP_TOKEN)/.test(error.message)?error.message:'Não foi possível iniciar o painel. Verifique a configuração e a porta.');process.exitCode=1;}
}
