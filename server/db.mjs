import {badRequest} from './errors.mjs';
import {createPostgres} from './postgres.mjs';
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

const isPostgresInterface=value=>value&&typeof value.query==='function'&&typeof value.transaction==='function'&&typeof value.close==='function';

/** Builds the panel repository on top of an already isolated PostgreSQL interface (query/transaction/close). */
export function createRepository(postgres){
  if(!isPostgresInterface(postgres))throw new Error('Interface PostgreSQL inválida.');
  const {query,transaction,withSession,close}=postgres;
  const number=value=>value===null||value===undefined?null:Number(value);
  // State helpers accept an optional executor (a transaction client) so callers can combine reads and writes atomically.
  const getState=async(key,fallback=null,executor=postgres)=>{const {rows}=await executor.query('SELECT value FROM state WHERE key = $1',[key]);return rows.length?rows[0].value:fallback;};
  const setState=(key,value,executor=postgres)=>executor.query('INSERT INTO state(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value',[key,JSON.stringify(value)]);
  const minuteOfDay='((time_ms / 60000 - 180) % 1440 + 1440) % 1440';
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
    const bounds=period(filters,now),window=hourWindow(filters);const args=[bounds.from,bounds.to];let where='time_ms >= $1 AND time_ms < $2';
    if(filters.client){if(typeof filters.client!=='string'||filters.client.length>256)throw badRequest('Cliente inválido.');args.push(filters.client);where+=` AND client = $${args.length}`;}
    if(window){where+=window.start<window.end?` AND (${minuteOfDay} >= $${args.length+1} AND ${minuteOfDay} < $${args.length+2})`:` AND (${minuteOfDay} >= $${args.length+1} OR ${minuteOfDay} < $${args.length+2})`;args.push(window.start,window.end);}
    return {...bounds,args,where,hours:window?.label??null};
  };
  const own=(map,key)=>Object.hasOwn(map,key)?map[key]:undefined;
  const namesFrom=(aliases,directory)=>(id,queryName)=>own(aliases,id)||own(directory,id)||queryName||id;
  /** One read of the aliases and the resolver directory; priority: alias > resolver name > query client_name > IP. */
  const names=async()=>{const [aliases,directory]=await Promise.all([getState('clientAliases',{}),getState('clientDirectory',{})]);return namesFrom(aliases,directory);};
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
    return transaction(async executor=>{
      // Aliases are a single read-modify-write JSON document: serialize writers so
      // two concurrent edits cannot drop each other's entry.
      await executor.query("SELECT pg_advisory_xact_lock(hashtext('corz:clientAliases'))");
      const aliases=new Map(Object.entries(await getState('clientAliases',{},executor)));
      const directory=await getState('clientDirectory',{},executor);
      const known=aliases.has(client)||Object.hasOwn(directory,client)||(await executor.query('SELECT 1 FROM queries WHERE client=$1 LIMIT 1',[client])).rowCount>0;
      if(!known)throw badRequest('Dispositivo não encontrado.');
      if(clean){if(!aliases.has(client)&&aliases.size>=MAX_ALIASES)throw badRequest(`Limite de ${MAX_ALIASES} nomes atingido.`);aliases.set(client,clean);}
      else aliases.delete(client);
      await setState('clientAliases',Object.fromEntries(aliases),executor);
      return {client,alias:clean||null};
    });
  };
  const groupRows=async(where,args,order='queries DESC,domain ASC',suffix='',suffixArgs=[])=>{
    const {rows}=await query(`SELECT domain,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,MAX(time_ms) last_ms FROM queries WHERE ${where} AND domain IS NOT NULL GROUP BY domain ORDER BY ${order} ${suffix}`,[...args,...suffixArgs]);
    return rows.map(row=>({domain:row.domain,queries:Number(row.queries),blocked:Number(row.blocked),lastSeen:new Date(Number(row.last_ms)).toISOString()}));
  };
  const overview=async(filters={},now=new Date())=>{
    const {where,args,from,to}=filter(filters,now);
    const totals=(await query(`SELECT COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT domain) domains,COUNT(DISTINCT client) clients FROM queries WHERE ${where}`,args)).rows[0];
    const interval=to-from<=2*86400000?3600000:86400000;
    const buckets=(await query(`SELECT ((time_ms - $${args.length+1}) / $${args.length+2})::bigint bucket,COUNT(*) queries,SUM(blocked) blocked FROM queries WHERE ${where} GROUP BY 1 ORDER BY 1`,[...args,from,interval])).rows;
    const byBucket=new Map(buckets.map(row=>[Number(row.bucket),row]));const series=[];for(let index=0;from+index*interval<to;index++){const row=byBucket.get(index);series.push({time:new Date(from+index*interval).toISOString(),queries:number(row?.queries)??0,blocked:number(row?.blocked)??0});}
    return {totals:{queries:Number(totals.queries),blocked:Number(totals.blocked),domains:Number(totals.domains),clients:Number(totals.clients)},series,topDomains:await groupRows(where,args,'queries DESC,domain ASC','LIMIT 10'),topBlocked:await groupRows(`${where} AND domain IN (SELECT domain FROM queries WHERE ${where} AND blocked=1)`,args,'blocked DESC,queries DESC,domain ASC','LIMIT 10'),period:{from:new Date(from).toISOString(),to:new Date(to).toISOString()}};
  };
  const domains=async(filters={},now=new Date())=>{
    const {where,args}=filter(filters,now);const pageNumber=(value,fallback,max)=>{const n=Number(value??fallback);if(!Number.isInteger(n)||n<1||n>max)throw badRequest('Paginação inválida.');return n;};const page=pageNumber(filters.page,1,1000000),pageSize=pageNumber(filters.pageSize,20,100);
    const search=filters.search??'';if(typeof search!=='string'||search.length>253)throw badRequest('Busca inválida.');const values=[...args,search.toLowerCase()];const clause=`${where} AND strpos(domain, $${args.length+1}) > 0`;
    const total=Number((await query(`SELECT COUNT(DISTINCT domain) n FROM queries WHERE ${clause}`,values)).rows[0].n);
    return {items:(await groupRows(clause,values,'queries DESC,domain ASC',`LIMIT $${values.length+1} OFFSET $${values.length+2}`,[pageSize,(page-1)*pageSize])).map(row=>({...row,isBlocked:false})),total,page,pageSize};
  };
  const siteClients=async(filters={},now=new Date())=>{
    const domain=filters.domain;if(typeof domain!=='string'||domain.length<1||domain.length>253||domain!==domain.toLowerCase())throw badRequest('Site inválido.');
    const {where,args,from,to}=filter({...filters,client:undefined},now);const nameOf=await names();
    const rows=(await query(`SELECT client,MAX(client_name) name,COUNT(*) queries,SUM(blocked) blocked,MAX(time_ms) last_ms FROM queries WHERE ${where} AND domain=$${args.length+1} GROUP BY client ORDER BY queries DESC,client ASC LIMIT 500`,[...args,domain])).rows;
    const items=rows.map(row=>({id:row.client,name:nameOf(row.client,row.name),queries:Number(row.queries),blocked:Number(row.blocked),lastSeen:new Date(Number(row.last_ms)).toISOString()}));
    const totals=(await query(`SELECT COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT client) clients FROM queries WHERE ${where} AND domain=$${args.length+1}`,[...args,domain])).rows[0];
    return {domain,items,totals:{queries:Number(totals.queries),blocked:Number(totals.blocked),clients:Number(totals.clients)},period:{from:new Date(from).toISOString(),to:new Date(to).toISOString()}};
  };
  const rowInput=row=>({identity:row.identity,occurrence:row.occurrence,precise_time:row.preciseTime,time_ms:row.timeMs,domain:row.domain??null,hostname:row.hostname,client:row.client,client_name:row.clientName??null,blocked:row.blocked?1:0,reason:row.reason,elapsed_ms:row.elapsedMs??null,cached:row.cached==null?null:row.cached?1:0,upstream:row.upstream??null});
  const ROW_COLUMNS='identity text, occurrence integer, precise_time text, time_ms bigint, domain text, hostname text, client text, client_name text, blocked integer, reason text, elapsed_ms double precision, cached integer, upstream text';
  const rowSelect='identity,occurrence,precise_time,time_ms,domain,hostname,client,client_name,blocked,reason,elapsed_ms,cached,upstream';
  const writeRows=async(client,rows)=>{
    if(rows.length===0)return 0;
    const input=JSON.stringify(rows.map(rowInput));
    const inserted=await client.query(`INSERT INTO queries(${rowSelect}) SELECT ${rowSelect} FROM jsonb_to_recordset($1::jsonb) AS x(${ROW_COLUMNS}) ON CONFLICT (identity, occurrence) DO NOTHING RETURNING 1`,[input]);
    await client.query(`UPDATE queries q SET elapsed_ms=COALESCE(q.elapsed_ms, x.elapsed_ms),cached=COALESCE(q.cached, x.cached),upstream=COALESCE(q.upstream, x.upstream) FROM jsonb_to_recordset($1::jsonb) AS x(${ROW_COLUMNS}) WHERE q.identity=x.identity AND q.occurrence=x.occurrence AND (x.elapsed_ms IS NOT NULL OR x.cached IS NOT NULL OR x.upstream IS NOT NULL) AND (q.elapsed_ms IS NULL OR q.cached IS NULL OR q.upstream IS NULL)`,[input]);
    return inserted.rowCount;
  };
  const importPage=(rows,checkpoint)=>transaction(async client=>{
    const count=await writeRows(client,rows);
    await setState('syncCheckpoint',checkpoint,client);
    return count;
  });
  const beginStage=()=>transaction(async client=>{await client.query('DELETE FROM sync_staging');await setState('syncCheckpoint',{offset:0,completed:false},client);});
  // Counts every identity of a page in one round-trip; an empty page must not query at all.
  const stageOccurrences=async identities=>{
    const unique=[...new Set(identities)];
    if(unique.length===0)return new Map();
    const {rows}=await query("SELECT payload ->> 'identity' identity,COUNT(*) n FROM sync_staging WHERE payload ->> 'identity' = ANY($1::text[]) GROUP BY 1",[unique]);
    return new Map(rows.map(row=>[row.identity,Number(row.n)]));
  };
  const stagePage=(rows,checkpoint)=>transaction(async client=>{await client.query('INSERT INTO sync_staging(payload) SELECT value FROM jsonb_array_elements($1::jsonb)',[JSON.stringify(rows)]);await setState('syncCheckpoint',checkpoint,client);});
  const stageColumns=`payload ->> 'identity',(payload ->> 'occurrence')::int,payload ->> 'preciseTime',(payload ->> 'timeMs')::bigint,payload ->> 'domain',payload ->> 'hostname',payload ->> 'client',payload ->> 'clientName',CASE WHEN (payload ->> 'blocked')::boolean THEN 1 ELSE 0 END,payload ->> 'reason',(payload ->> 'elapsedMs')::double precision,CASE WHEN payload ->> 'cached' IS NULL THEN NULL WHEN (payload ->> 'cached')::boolean THEN 1 ELSE 0 END,payload ->> 'upstream'`;
  const commitStage=(checkpoint,syncState,cutoff=0)=>transaction(async client=>{
    const inserted=await client.query(`INSERT INTO queries(${rowSelect}) SELECT ${stageColumns} FROM sync_staging WHERE (payload ->> 'timeMs')::bigint >= $1 ON CONFLICT (identity, occurrence) DO NOTHING RETURNING 1`,[cutoff]);
    await client.query(`UPDATE queries q SET elapsed_ms=COALESCE(q.elapsed_ms,(s.payload ->> 'elapsedMs')::double precision),cached=COALESCE(q.cached,CASE WHEN s.payload ->> 'cached' IS NULL THEN NULL WHEN (s.payload ->> 'cached')::boolean THEN 1 ELSE 0 END),upstream=COALESCE(q.upstream,s.payload ->> 'upstream') FROM sync_staging s WHERE (s.payload ->> 'timeMs')::bigint >= $1 AND q.identity=(s.payload ->> 'identity') AND q.occurrence=(s.payload ->> 'occurrence')::int AND ((s.payload ->> 'elapsedMs') IS NOT NULL OR (s.payload ->> 'cached') IS NOT NULL OR (s.payload ->> 'upstream') IS NOT NULL) AND (q.elapsed_ms IS NULL OR q.cached IS NULL OR q.upstream IS NULL)`,[cutoff]);
    await client.query('DELETE FROM sync_staging');
    await setState('syncCheckpoint',checkpoint,client);
    await setState('sync',syncState,client);
    return inserted.rowCount;
  });
  const retain=async cutoff=>{await query('DELETE FROM queries WHERE time_ms < $1',[cutoff]);await query('DELETE FROM sessions WHERE expires_at < $1',[Date.now()]);};
  const clients=async()=>{
    const [aliases,directory]=await Promise.all([getState('clientAliases',{}),getState('clientDirectory',{})]),nameOf=namesFrom(aliases,directory);
    const entry=(id,queryName,queries,lastMs)=>({id,name:nameOf(id,queryName),alias:own(aliases,id)||null,originalName:own(directory,id)||queryName||null,queries,lastSeen:lastMs==null?null:new Date(lastMs).toISOString()});
    const list=new Map();
    for(const id of [...Object.keys(directory),...Object.keys(aliases)])list.set(id,entry(id,null,0,null));
    for(const row of (await query('SELECT client AS id,MAX(client_name) AS name,COUNT(*) AS queries,MAX(time_ms) AS last_ms FROM queries GROUP BY client')).rows)list.set(row.id,entry(row.id,row.name,Number(row.queries),number(row.last_ms)));
    return [...list.values()].sort((a,b)=>b.queries-a.queries||a.id.localeCompare(b.id));
  };
  const coverage=async()=>{const row=(await query('SELECT COUNT(*) imported_count,MIN(time_ms) oldest_ms,MAX(time_ms) latest_ms FROM queries')).rows[0];return {importedCount:Number(row.imported_count),oldestMs:number(row.oldest_ms),latestMs:number(row.latest_ms)};};
  const audit=async()=>(await query('SELECT id,action,domain,actor,status,created_at AS "createdAt",detail FROM audit ORDER BY id DESC LIMIT 50')).rows;
  const {insights,latency,hiddenDomains,clientActivity,clientDay}=createInsights({query,filter,getState,names});
  return {query,transaction,...(typeof withSession==='function'?{withSession}:{}),close,getState,setState,overview,domains,siteClients,insights,latency,hiddenDomains,clientActivity,clientDay,
    setHiddenDomains(items){return setState('hiddenDomains',items).then(()=>items);},
    setClientAlias,
    importPage,beginStage,stageOccurrences,stagePage,commitStage,retain,clients,coverage,audit};
}

/** Accepts a PostgreSQL interface (query/transaction/close) or a DATABASE_URL / {databaseUrl} config. */
export function openDatabase(input){
  if(isPostgresInterface(input))return createRepository(input);
  const config=typeof input==='string'?{databaseUrl:input}:{...(input??{})};
  return createRepository(createPostgres(config));
}
