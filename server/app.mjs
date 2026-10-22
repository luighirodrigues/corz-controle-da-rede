import express from 'express';
import helmet from 'helmet';
import {createAuth,hashPassword,verifyPassword,validateUser,publicUser,safeEqual} from './auth.mjs';
import {HttpError,badRequest} from './errors.mjs';

export function createApp({config,db,adguard,sync,blocks}) {
  const app=express();app.disable('x-powered-by');app.use(helmet({contentSecurityPolicy:config.nodeEnv==='development'?false:{directives:{upgradeInsecureRequests:config.appOrigin.startsWith('http:')?null:[]}}}));
  const auth=createAuth({config,db}),api=express.Router();app.use('/api',api);
  api.use((_req,res,next)=>{res.setHeader('Cache-Control','no-store');next();});
  api.use((req,_res,next)=>{if(['POST','PATCH','DELETE','PUT'].includes(req.method)){
    if(req.get('origin')!==config.appOrigin)return next(new HttpError(403,'Origem não autorizada.'));
    if((req.get('content-length')&&req.get('content-length')!=='0')&&!req.is('application/json'))return next(new HttpError(415,'Envie os dados em JSON.'));
  }next();});
  api.use(express.json({limit:'16kb',strict:true}));api.use(auth.middleware);
  api.use((req,_res,next)=>{if(['POST','PATCH','DELETE','PUT'].includes(req.method)&&!['/setup','/login'].includes(req.path)&&req.user&&!safeEqual(req.get('x-csrf-token'),req.session.csrf))return next(new HttpError(403,'Sessão de formulário inválida. Atualize a página.'));next();});
  const attempts=new Map();
  const rateLimit=(req,_res,next)=>{const now=Date.now();for(const [key,value]of attempts)if(value.until<now)attempts.delete(key);const canonicalPath=req.path.toLowerCase().replace(/\/+$/,'');const key=`${req.ip}:${canonicalPath}`;const entry=attempts.get(key)??{count:0,until:now+15*60000};if(entry.count>=10)return next(new HttpError(429,'Muitas tentativas. Aguarde 15 minutos.'));entry.count++;attempts.set(key,entry);next();};
  const userById=id=>{if(!/^\d+$/.test(String(id)))throw badRequest('Usuário inválido.');const row=db.sql.prepare('SELECT * FROM users WHERE id=?').get(Number(id));if(!row)throw new HttpError(404,'Usuário não encontrado.');return row;};
  api.get('/session',(req,res)=>res.json(auth.session(req)));
  api.post('/setup',rateLimit,async(req,res)=>{
    if(db.sql.prepare('SELECT COUNT(*) n FROM users').get().n)throw new HttpError(409,'A configuração inicial já foi concluída.');
    if(!safeEqual(req.body?.token,config.setupToken))throw new HttpError(403,'Token de instalação inválido.');
    const data=validateUser({...req.body,role:'admin'}),passwordHash=await hashPassword(data.password);
    const user=db.tx(()=>{if(db.sql.prepare('SELECT COUNT(*) n FROM users').get().n)throw new HttpError(409,'A configuração inicial já foi concluída.');const row=db.sql.prepare('INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?) RETURNING *').get(data.name,data.username,passwordHash,'admin',new Date().toISOString());return row;});
    res.json(auth.issue(res,user));
  });
  api.post('/login',rateLimit,async(req,res)=>{
    if(typeof req.body?.username!=='string'||typeof req.body?.password!=='string'||req.body.username.length>64||req.body.password.length>256)throw badRequest('Informe login e senha.');
    const row=db.sql.prepare('SELECT * FROM users WHERE username=?').get(req.body.username.trim().toLowerCase());
    const dummy='scrypt$32768$8$1$0123456789abcdef0123456789abcdef$'+'00'.repeat(64);
    const valid=await verifyPassword(req.body.password,row?.password_hash??dummy);if(!row||!valid)throw new HttpError(401,'Login ou senha inválidos.');
    const current=db.sql.prepare('SELECT * FROM users WHERE id=?').get(row.id);
    if(!current||!safeEqual(current.password_hash,row.password_hash))throw new HttpError(401,'Login ou senha inválidos.');
    if(req.session)db.sql.prepare('DELETE FROM sessions WHERE hash=?').run(req.session.hash);res.json(auth.issue(res,current));
  });
  api.post('/logout',auth.requireUser,(req,res)=>{auth.logout(req,res);res.json({ok:true});});
  api.use(auth.requireUser);
  api.get('/status',async(_req,res)=>{let connection;if(adguard.connectionStatus){adguard.refreshStatus();connection=adguard.connectionStatus();}else{try{const data=await adguard.status();connection={connected:true,version:data.version,protectionEnabled:data.protection_enabled,error:null};}catch(error){connection={connected:false,version:null,protectionEnabled:null,error:error.message};}}res.json({adguard:connection,sync:sync.status(),retentionDays:config.retentionDays});});
  api.get('/clients',(_req,res)=>res.json({items:db.clients()}));
  api.get('/overview',(req,res)=>res.json(db.overview(req.query)));
  api.get('/domains',(req,res)=>{const result=db.domains(req.query);const rules=db.getState('rulesCache',[]);const simple=blocks.cachedDomains?.(rules)??new Set();result.items=result.items.map(row=>({...row,isBlocked:[...simple].some(domain=>row.domain===domain||row.domain.endsWith(`.${domain}`))}));res.json(result);});
  api.post('/sync',auth.requireAdmin,async(_req,res)=>{await sync.run();res.json({ok:true});});
  api.get('/blocks',async(_req,res)=>res.json(await blocks.list()));
  api.post('/blocks',auth.requireAdmin,async(req,res)=>res.json(await blocks.add(req.body?.domain,req.user)));
  api.delete('/blocks',auth.requireAdmin,async(req,res)=>res.json(await blocks.remove(req.body?.domain,req.body?.rule,req.user)));
  api.get('/audit',(_req,res)=>res.json({items:db.audit()}));
  api.get('/users',auth.requireAdmin,(_req,res)=>res.json({items:db.sql.prepare('SELECT id,name,username,role,created_at AS createdAt FROM users ORDER BY id').all()}));
  api.post('/users',auth.requireAdmin,async(req,res)=>{
    const data=validateUser(req.body),passwordHash=await hashPassword(data.password);
    const user=db.sql.prepare('INSERT INTO users(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?) RETURNING *').get(data.name,data.username,passwordHash,data.role,new Date().toISOString());res.status(201).json({user:publicUser(user)});
  });
  api.patch('/users/:id',auth.requireAdmin,async(req,res)=>{
    userById(req.params.id);const data=validateUser(req.body,{passwordRequired:false});const passwordHash=data.password?await hashPassword(data.password):null;
    const user=db.tx(()=>{const current=userById(req.params.id);if(current.role==='admin'&&data.role!=='admin'&&db.sql.prepare("SELECT COUNT(*) n FROM users WHERE role='admin'").get().n<=1)throw new HttpError(409,'Mantenha pelo menos um administrador.');
      const updated=db.sql.prepare('UPDATE users SET name=?,username=?,role=?,password_hash=? WHERE id=? RETURNING *').get(data.name,data.username,data.role,passwordHash??current.password_hash,current.id);if(passwordHash||current.role!==data.role)auth.revoke(current.id);return updated;});res.json({user:publicUser(user)});
  });
  api.delete('/users/:id',auth.requireAdmin,(req,res)=>{db.tx(()=>{const current=userById(req.params.id);if(current.id===req.user.id)throw new HttpError(409,'Não é permitido excluir a própria conta.');if(current.role==='admin'&&db.sql.prepare("SELECT COUNT(*) n FROM users WHERE role='admin'").get().n<=1)throw new HttpError(409,'Mantenha pelo menos um administrador.');db.sql.prepare('DELETE FROM users WHERE id=?').run(current.id);});res.json({ok:true});});
  api.use((_req,_res,next)=>next(new HttpError(404,'Rota não encontrada.')));
  app.use((error,_req,res,_next)=>{const status=error.status??(String(error.code).startsWith('ERR_SQLITE_CONSTRAINT')?409:500);let message=status===500?'Ocorreu um erro interno.':error.message;if(String(error.message).includes('UNIQUE constraint failed')){message='Este login já está em uso.';res.status(409).json({error:message});return;}if(error.type==='entity.parse.failed')message='JSON inválido.';res.status(status).json({error:message});});
  return app;
}
