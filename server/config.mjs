import {resolve} from 'node:path';
import {isIP} from 'node:net';

export function loadConfig(env=process.env) {
  const integer=(name,fallback,min,max)=>{const value=Number(env[name]??fallback);if(!Number.isInteger(value)||value<min||value>max)throw new Error(`${name} inválido.`);return value;};
  const url=(name,fallback,originOnly=false)=>{let value;try{value=new URL(env[name]??fallback);}catch{throw new Error(`${name} inválido.`);}if(!['http:','https:'].includes(value.protocol)||value.username||value.password||value.search||value.hash||(originOnly&&value.pathname!=='/'))throw new Error(`${name} inválido.`);return originOnly?value.origin:value.href.replace(/\/$/,'');};
  const nodeEnv=env.NODE_ENV??'development';if(!['development','production','test'].includes(nodeEnv))throw new Error('NODE_ENV inválido.');
  const appOrigin=url('APP_ORIGIN','http://localhost:3080',true);
  const secureDefault=appOrigin.startsWith('https:');
  if(env.COOKIE_SECURE!==undefined&&!['true','false'].includes(env.COOKIE_SECURE))throw new Error('COOKIE_SECURE inválido.');
  const cookieSecure=env.COOKIE_SECURE===undefined?secureDefault:env.COOKIE_SECURE==='true';
  if(cookieSecure!==secureDefault)throw new Error('COOKIE_SECURE deve corresponder ao HTTPS de APP_ORIGIN.');
  const host=env.HOST??'127.0.0.1';if(!isIP(host)&&host!=='localhost')throw new Error('HOST deve ser IP ou localhost.');
  const adguardUsername=env.ADGUARD_USERNAME,adguardPassword=env.ADGUARD_PASSWORD;
  if(!adguardUsername||!adguardPassword||/[\r\n:]/.test(adguardUsername)||/[\r\n]/.test(adguardPassword))throw new Error('Configure ADGUARD_USERNAME e ADGUARD_PASSWORD.');
  const setupToken=env.SETUP_TOKEN;if(typeof setupToken!=='string'||setupToken.length<24||setupToken.length>256)throw new Error('SETUP_TOKEN exige entre 24 e 256 caracteres.');
  const dbPath=env.DB_PATH??'data/corz.sqlite';if(!dbPath||dbPath.includes('\0'))throw new Error('DB_PATH inválido.');
  return {nodeEnv,port:integer('PORT',3080,1,65535),host,appOrigin,cookieSecure,adguardUrl:url('ADGUARD_URL',undefined),adguardUsername,adguardPassword,setupToken,dbPath:resolve(dbPath),syncIntervalSeconds:integer('SYNC_INTERVAL_SECONDS',30,5,86400),retentionDays:integer('RETENTION_DAYS',90,1,3650),requestTimeoutMs:8000};
}
