import {DatabaseSync} from 'node:sqlite';
import {mkdirSync,existsSync,chmodSync} from 'node:fs';
import {dirname} from 'node:path';
import {badRequest} from './errors.mjs';
import {migrateSecurity} from './migrations/security.mjs';
import {createInsights} from './insights.mjs';

const saoPauloDate=new Intl.DateTimeFormat('en-CA',{timeZone:'America/Sao_Paulo',year:'numeric',month:'2-digit',day:'2-digit'});
function localDate(ms){const parts=Object.fromEntries(saoPauloDate.formatToParts(ms).map(part=>[part.type,part.value]));return `${parts.year.padStart(4,'0')}-${parts.month}-${parts.day}`;}
function localMidnight(date){let low=Date.parse(`${date}T00:00:00Z`)-86400000,high=low+3*86400000;while(low<high){const middle=Math.floor((low+high)/2);if(localDate(middle)<date)low=middle+1;else high=middle;}return low;}

export function period(filters={},now=new Date()) {
  const range=filters.range??'24h';let from,to;
  if(range==='custom'){
    const date=value=>{const ms=typeof value==='string'?Date.parse(`${value}T00:00:00Z`):NaN;if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value)||!Number.isFinite(ms)||new Date(ms).toISOString().slice(0,10)!==value)throw badRequest('Informe datas válidas.');return value;};
    const fromDate=date(filters.from),toDate=date(filters.to);
    from=localMidnight(fromDate);to=localMidnight(new Date(Date.parse(`${toDate}T00:00:00Z`)+86400000).toISOString().slice(0,10));
    if(!Number.isFinite(from)||!Number.isFinite(to)||to<=from||to-from>366*86400000)throw badRequest('O período deve ter no máximo 366 dias.');
  }else{const days={'24h':1,'7d':7,'30d':30}[range];if(!days)throw badRequest('Período inválido.');to=now.getTime();from=to-days*86400000;}
  return {from,to};
}
export function openDatabase(path) {
  const fresh=path!==':memory:'&&!existsSync(path);
  if(path!==':memory:')mkdirSync(dirname(path),{recursive:true,mode:0o700});
  const sql=new DatabaseSync(path);
  if(fresh)chmodSync(path,0o600);
  sql.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;');
  sql.exec(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE COLLATE NOCASE,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','viewer')),created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS queries(identity TEXT NOT NULL,occurrence INTEGER NOT NULL,precise_time TEXT NOT NULL,time_ms INTEGER NOT NULL,domain TEXT,hostname TEXT NOT NULL,client TEXT NOT NULL,client_name TEXT,blocked INTEGER NOT NULL,reason TEXT NOT NULL,elapsed_ms REAL,cached INTEGER,upstream TEXT,PRIMARY KEY(identity,occurrence));
    CREATE INDEX IF NOT EXISTS queries_time ON queries(time_ms);CREATE INDEX IF NOT EXISTS queries_domain ON queries(domain,time_ms);CREATE INDEX IF NOT EXISTS queries_client ON queries(client,time_ms);
    CREATE TABLE IF NOT EXISTS state(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sync_staging(position INTEGER PRIMARY KEY,payload TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS sync_staging_identity ON sync_staging(json_extract(payload,'$.identity'));
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,action TEXT NOT NULL,domain TEXT NOT NULL,rule TEXT NOT NULL,actor TEXT NOT NULL,status TEXT NOT NULL,created_at TEXT NOT NULL,detail TEXT NOT NULL,baseline_count INTEGER NOT NULL DEFAULT 0,expected_count INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS managed_rules(rule TEXT PRIMARY KEY,domain TEXT NOT NULL,created_at TEXT NOT NULL,created_by TEXT NOT NULL);`);
  if(!sql.prepare('PRAGMA table_info(audit)').all().some(column=>column.name==='expected_count'))sql.exec('ALTER TABLE audit ADD COLUMN expected_count INTEGER NOT NULL DEFAULT 0');
  const queryColumns=sql.prepare('PRAGMA table_info(queries)').all().map(column=>column.name);
  if(!queryColumns.includes('elapsed_ms')){
    sql.exec('BEGIN IMMEDIATE');
    try{for(const [name,type] of [['elapsed_ms','REAL'],['cached','INTEGER'],['upstream','TEXT']])if(!queryColumns.includes(name))sql.exec(`ALTER TABLE queries ADD COLUMN ${name} ${type}`);
      sql.prepare('INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('latencyBackfill',JSON.stringify({pending:true}));sql.exec('COMMIT');}
    catch(error){sql.exec('ROLLBACK');throw error;}
  }
  migrateSecurity(sql);
  const tx=fn=>{sql.exec('BEGIN IMMEDIATE');try{const result=fn();sql.exec('COMMIT');return result;}catch(error){sql.exec('ROLLBACK');throw error;}};
  const getState=(key,fallback=null)=>{const row=sql.prepare('SELECT value FROM state WHERE key=?').get(key);return row?JSON.parse(row.value):fallback;};
  const setState=(key,value)=>sql.prepare('INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key,JSON.stringify(value));
  const minuteOfDay='((time_ms/60000-180)%1440+1440)%1440';
  // Brazil has had no daylight saving since 2019, so Brasilia is a fixed UTC-3.
  const hourWindow=filters=>{
    const {hourFrom,hourTo}=filters,absent=value=>value===undefined||value==='';
    if(absent(hourFrom)&&absent(hourTo))return null;
    const minutes=value=>{const match=typeof value==='string'?/^([01]\d|2[0-3]):([0-5]\d)$/.exec(value):null;if(!match)throw badRequest('Faixa de horário inválida.');return Number(match[1])*60+Number(match[2]);};
    if(absent(hourFrom)||absent(hourTo))throw badRequest('Faixa de horário inválida.');
    const start=minutes(hourFrom),end=minutes(hourTo);if(start===end)throw badRequest('Faixa de horário inválida.');
    return {start,end,label:{from:hourFrom,to:hourTo}};
  };
  const filter=(filters,now)=>{
    const bounds=period(filters,now),window=hourWindow(filters);const args=[bounds.from,bounds.to];let where='time_ms>=? AND time_ms<?';
    if(filters.client){if(typeof filters.client!=='string'||filters.client.length>256)throw badRequest('Cliente inválido.');where+=' AND client=?';args.push(filters.client);}
    if(window){where+=window.start<window.end?` AND (${minuteOfDay}>=? AND ${minuteOfDay}<?)`:` AND (${minuteOfDay}>=? OR ${minuteOfDay}<?)`;args.push(window.start,window.end);}
    return {...bounds,args,where,hours:window?.label??null};
  };
  const own=(map,key)=>Object.hasOwn(map,key)?map[key]:undefined;
  /** One read of the aliases and the resolver directory; priority: alias > resolver name > query client_name > IP. */
  const names=()=>{const aliases=getState('clientAliases',{}),directory=getState('clientDirectory',{});return (id,queryName)=>own(aliases,id)||own(directory,id)||queryName||id;};
  const MAX_ALIASES=2000,MAX_ALIAS_LENGTH=64;
  const cleanAlias=name=>{
    if(name===null)return '';
    if(typeof name!=='string')throw badRequest('Informe um nome válido.');
    const clean=name.replace(/\s+/g,' ').trim();
    if(/[\p{Cc}\p{Cf}]/u.test(clean))throw badRequest('O nome tem caracteres não permitidos.');
    if([...clean].length>MAX_ALIAS_LENGTH)throw badRequest(`O nome pode ter no máximo ${MAX_ALIAS_LENGTH} caracteres.`);
    return clean;
  };
  const setClientAlias=(client,name)=>{
    if(typeof client!=='string'||client.length<1||client.length>256)throw badRequest('Dispositivo não encontrado.');
    const clean=cleanAlias(name);
    return tx(()=>{
      const aliases=new Map(Object.entries(getState('clientAliases',{})));
      const known=aliases.has(client)||Object.hasOwn(getState('clientDirectory',{}),client)||sql.prepare('SELECT 1 FROM queries WHERE client=? LIMIT 1').get(client)!==undefined;
      if(!known)throw badRequest('Dispositivo não encontrado.');
      if(clean){if(!aliases.has(client)&&aliases.size>=MAX_ALIASES)throw badRequest(`Limite de ${MAX_ALIASES} nomes atingido.`);aliases.set(client,clean);}
      else aliases.delete(client);
      setState('clientAliases',Object.fromEntries(aliases));
      return {client,alias:clean||null};
    });
  };
  const groupRows=(where,args,order='queries DESC,domain ASC',suffix='')=>sql.prepare(`SELECT domain,COUNT(*) queries,SUM(blocked) blocked,MAX(time_ms) lastMs FROM queries WHERE ${where} AND domain IS NOT NULL GROUP BY domain ORDER BY ${order} ${suffix}`).all(...args).map(row=>({domain:row.domain,queries:row.queries,blocked:row.blocked,lastSeen:new Date(row.lastMs).toISOString()}));
  const overview=(filters={},now=new Date())=>{
    const {where,args,from,to}=filter(filters,now);
    const totals=sql.prepare(`SELECT COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT domain) domains,COUNT(DISTINCT client) clients FROM queries WHERE ${where}`).get(...args);
    const interval=to-from<=2*86400000?3600000:86400000;
    const buckets=sql.prepare(`SELECT CAST((time_ms-?)/? AS INTEGER) bucket,COUNT(*) queries,SUM(blocked) blocked FROM queries WHERE ${where} GROUP BY bucket ORDER BY bucket`).all(from,interval,...args);
    const byBucket=new Map(buckets.map(row=>[row.bucket,row]));const series=[];for(let index=0;from+index*interval<to;index++){const row=byBucket.get(index);series.push({time:new Date(from+index*interval).toISOString(),queries:row?.queries??0,blocked:row?.blocked??0});}
    return {totals,series,topDomains:groupRows(where,args,'queries DESC,domain ASC','LIMIT 10'),topBlocked:groupRows(`${where} AND domain IN (SELECT domain FROM queries WHERE ${where} AND blocked=1)`,[...args,...args],'blocked DESC,queries DESC,domain ASC','LIMIT 10'),period:{from:new Date(from).toISOString(),to:new Date(to).toISOString()}};
  };
  const domains=(filters={},now=new Date())=>{
    const {where,args}=filter(filters,now);const number=(value,fallback,max)=>{const n=Number(value??fallback);if(!Number.isInteger(n)||n<1||n>max)throw badRequest('Paginação inválida.');return n;};const page=number(filters.page,1,1000000),pageSize=number(filters.pageSize,20,100);
    const search=filters.search??'';if(typeof search!=='string'||search.length>253)throw badRequest('Busca inválida.');const clause=`${where} AND instr(domain,?)>0`,values=[...args,search.toLowerCase()];
    const total=sql.prepare(`SELECT COUNT(DISTINCT domain) n FROM queries WHERE ${clause}`).get(...values).n;
    return {items:groupRows(clause,values,'queries DESC,domain ASC',`LIMIT ${pageSize} OFFSET ${(page-1)*pageSize}`).map(row=>({...row,isBlocked:false})),total,page,pageSize};
  };
  const siteClients=(filters={},now=new Date())=>{
    const domain=filters.domain;if(typeof domain!=='string'||domain.length<1||domain.length>253||domain!==domain.toLowerCase())throw badRequest('Site inválido.');
    const {where,args,from,to}=filter({...filters,client:undefined},now);const nameOf=names();
    const items=sql.prepare(`SELECT client,MAX(client_name) name,COUNT(*) queries,SUM(blocked) blocked,MAX(time_ms) lastMs FROM queries WHERE ${where} AND domain=? GROUP BY client ORDER BY queries DESC,client ASC LIMIT 500`).all(...args,domain).map(row=>({id:row.client,name:nameOf(row.client,row.name),queries:row.queries,blocked:row.blocked,lastSeen:new Date(row.lastMs).toISOString()}));
    const totals=sql.prepare(`SELECT COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT client) clients FROM queries WHERE ${where} AND domain=?`).get(...args,domain);
    return {domain,items,totals,period:{from:new Date(from).toISOString(),to:new Date(to).toISOString()}};
  };
  const insertRow=sql.prepare('INSERT OR IGNORE INTO queries(identity,occurrence,precise_time,time_ms,domain,hostname,client,client_name,blocked,reason,elapsed_ms,cached,upstream) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)');
  const fillRow=sql.prepare('UPDATE queries SET elapsed_ms=COALESCE(elapsed_ms,?),cached=COALESCE(cached,?),upstream=COALESCE(upstream,?) WHERE identity=? AND occurrence=?');
  // Returns 1 only for a new row; an existing row just gets its missing latency fields filled.
  const insert={run(row){
    const elapsed=row.elapsedMs??null,cached=row.cached==null?null:row.cached?1:0,upstream=row.upstream??null;
    const result=insertRow.run(row.identity,row.occurrence,row.preciseTime,row.timeMs,row.domain,row.hostname,row.client,row.clientName,row.blocked?1:0,row.reason,elapsed,cached,upstream);
    if(Number(result.changes)===0&&(elapsed!==null||cached!==null||upstream!==null))fillRow.run(elapsed,cached,upstream,row.identity,row.occurrence);
    return result;}};
  const {insights,latency,hiddenDomains,clientActivity,clientDay}=createInsights({sql,filter,getState,names});
  return {sql,tx,getState,setState,overview,domains,siteClients,insights,latency,hiddenDomains,clientActivity,clientDay,
    setHiddenDomains(items){setState('hiddenDomains',items);return items;},
    setClientAlias,
    importPage(rows,checkpoint){return tx(()=>{let count=0;for(const row of rows)count+=Number(insert.run(row).changes);setState('syncCheckpoint',checkpoint);return count;});},
    beginStage(){tx(()=>{sql.prepare('DELETE FROM sync_staging').run();setState('syncCheckpoint',{offset:0,completed:false});});},
    stageOccurrences(identity){return sql.prepare("SELECT COUNT(*) n FROM sync_staging WHERE json_extract(payload,'$.identity')=?").get(identity).n;},
    stagePage(rows,checkpoint){tx(()=>{const stage=sql.prepare('INSERT INTO sync_staging(payload) VALUES(?)');for(const row of rows)stage.run(JSON.stringify(row));setState('syncCheckpoint',checkpoint);});},
    commitStage(checkpoint,syncState,cutoff=-Infinity,extraState={}){return tx(()=>{let count=0;for(const {payload} of sql.prepare('SELECT payload FROM sync_staging ORDER BY position').iterate()){const row=JSON.parse(payload);if(row.timeMs>=cutoff)count+=Number(insert.run(row).changes);}sql.prepare('DELETE FROM sync_staging').run();setState('syncCheckpoint',checkpoint);setState('sync',syncState);for(const [key,value] of Object.entries(extraState))setState(key,value);return count;});},
    retain(cutoff){sql.prepare('DELETE FROM queries WHERE time_ms<?').run(cutoff);sql.prepare('DELETE FROM sessions WHERE expires_at<?').run(Date.now());},
    clients(){
      const aliases=getState('clientAliases',{}),directory=getState('clientDirectory',{}),nameOf=names();
      const entry=(id,queryName,queries,lastMs)=>({id,name:nameOf(id,queryName),alias:own(aliases,id)||null,originalName:own(directory,id)||queryName||null,queries,lastSeen:lastMs==null?null:new Date(lastMs).toISOString()});
      const clients=new Map();
      for(const id of [...Object.keys(directory),...Object.keys(aliases)])clients.set(id,entry(id,null,0,null));
      for(const row of sql.prepare('SELECT client AS id,MAX(client_name) AS name,COUNT(*) AS queries,MAX(time_ms) AS lastMs FROM queries GROUP BY client').all())clients.set(row.id,entry(row.id,row.name,row.queries,row.lastMs));
      return [...clients.values()].sort((a,b)=>b.queries-a.queries||a.id.localeCompare(b.id));
    },
    coverage(){return sql.prepare('SELECT COUNT(*) importedCount,MIN(time_ms) oldestMs,MAX(time_ms) latestMs FROM queries').get();},
    audit(){return sql.prepare('SELECT id,action,domain,actor,status,created_at AS createdAt,detail FROM audit ORDER BY id DESC LIMIT 50').all();},
    close(){sql.close();}};
}
