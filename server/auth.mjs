import {randomBytes,scrypt as scryptCallback,timingSafeEqual,createHash} from 'node:crypto';
import {promisify} from 'node:util';
import {HttpError,badRequest} from './errors.mjs';
const scrypt=promisify(scryptCallback),params={N:32768,r:8,p:1,maxmem:64*1024*1024};
export const publicUser=row=>row?{id:row.id,name:row.name,username:row.username,role:row.role}:null;
export function safeEqual(a,b){const left=Buffer.from(String(a??'')),right=Buffer.from(String(b??''));return left.length===right.length&&timingSafeEqual(left,right);}
export async function hashPassword(password){const salt=randomBytes(16).toString('hex');const hash=await scrypt(password,salt,64,params);return `scrypt$32768$8$1$${salt}$${hash.toString('hex')}`;}
export async function verifyPassword(password,stored){try{const [kind,n,r,p,salt,hash]=stored.split('$');if(kind!=='scrypt'||n!=='32768'||r!=='8'||p!=='1')return false;const actual=await scrypt(password,salt,64,params);return safeEqual(actual.toString('hex'),hash);}catch{return false;}}
export function validateUser(body,{passwordRequired=true}={}){
  if(!body||typeof body!=='object'||Array.isArray(body))throw badRequest('Dados de usuário inválidos.');
  const name=typeof body.name==='string'?body.name.trim():'';const username=typeof body.username==='string'?body.username.trim().toLowerCase():'';
  if(name.length<2||name.length>100||/[\x00-\x1f]/.test(name)||!(/^[a-z0-9._-]{3,64}$/).test(username))throw badRequest('Informe nome e login válidos (3 a 64 caracteres no login).');
  if(!['admin','viewer'].includes(body.role))throw badRequest('Perfil inválido.');
  const password=body.password;if((passwordRequired||password)&& (typeof password!=='string'||password.length<10||password.length>256))throw badRequest('A senha deve ter entre 10 e 256 caracteres.');
  if(password!==undefined&&typeof password!=='string')throw badRequest('Senha inválida.');
  return {name,username,role:body.role,password};
}
export function createAuth({db,config}) {
  const sessionMs=12*3600000;
  const digest=token=>createHash('sha256').update(token).digest('hex');
  const cookie=(res,token,maxAge=sessionMs)=>res.cookie('corz_session',token,{httpOnly:true,sameSite:'strict',secure:config.cookieSecure,path:'/',maxAge});
  const issue=(res,user)=>{const token=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url');db.sql.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(digest(token),user.id,csrf,Date.now()+sessionMs);cookie(res,token);return {user:publicUser(user),csrfToken:csrf,setupRequired:false};};
  const middleware=(req,_res,next)=>{const raw=req.headers.cookie?.split(';').map(x=>x.trim()).find(x=>x.startsWith('corz_session='))?.slice(13);if(raw&&/^[\w-]{43}$/.test(raw)){const row=db.sql.prepare('SELECT u.*,s.csrf,s.hash AS session_hash FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires_at>?').get(digest(raw),Date.now());if(row){req.user=publicUser(row);req.session={csrf:row.csrf,hash:row.session_hash};}}next();};
  const requireUser=(req,_res,next)=>req.user?next():next(new HttpError(401,'Entre para continuar.'));
  const requireAdmin=(req,_res,next)=>req.user?.role==='admin'?next():next(new HttpError(req.user?403:401,req.user?'Apenas administradores podem executar esta ação.':'Entre para continuar.'));
  return {issue,middleware,requireUser,requireAdmin,
    session(req){return {user:req.user??null,csrfToken:req.session?.csrf??null,setupRequired:db.sql.prepare('SELECT COUNT(*) n FROM users').get().n===0};},
    logout(req,res){if(req.session)db.sql.prepare('DELETE FROM sessions WHERE hash=?').run(req.session.hash);cookie(res,'',0);},
    revoke(id){db.sql.prepare('DELETE FROM sessions WHERE user_id=?').run(id);}};
}
