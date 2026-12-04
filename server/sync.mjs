import {createHash} from 'node:crypto';
import {isIP} from 'node:net';
import {parse} from 'tldts';
import {buildServiceCatalog} from './insights.mjs';

export function canonical(value){if(Array.isArray(value))return `[${value.map(canonical).join(',')}]`;if(value&&typeof value==='object')return `{${Object.keys(value).sort().map(key=>`${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;return JSON.stringify(value??null);}
export function timestampNs(value){
  if(typeof value!=='string')throw new Error('Consulta recebida sem horário válido.');
  const match=/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/.exec(value);
  if(!match||!Number.isFinite(Date.parse(`${match[1]}${match[3]}`)))throw new Error('Horário de consulta inválido.');
  return BigInt(Date.parse(`${match[1]}${match[3]}`))*1000000n+BigInt((match[2]??'').padEnd(9,'0'));
}
export function formatNs(ns){const seconds=ns/1000000000n,fraction=ns%1000000000n;return `${new Date(Number(seconds)*1000).toISOString().slice(0,19)}.${String(fraction).padStart(9,'0')}Z`;}
function latency(entry){
  const raw=entry.elapsedMs,value=typeof raw==='number'?raw:typeof raw==='string'&&raw.trim()!==''?Number(raw):NaN;
  const upstream=typeof entry.upstream==='string'&&entry.upstream.length>0&&entry.upstream.length<=256?entry.upstream:null;
  return {elapsedMs:Number.isFinite(value)&&value>=0&&value<=60000?value:null,cached:typeof entry.cached==='boolean'?entry.cached:null,upstream};
}
function normalize(entry){
  if(!entry||typeof entry.question?.name!=='string'||typeof entry.client!=='string'||typeof entry.reason!=='string')throw new Error('Consulta inválida recebida do resolvedor DNS.');
  const ns=timestampNs(entry.time),hostname=entry.question.name.toLowerCase().replace(/\.$/,'');
  if(hostname.length>253||entry.client.length>256)throw new Error('Consulta inválida recebida do resolvedor DNS.');
  const parsed=parse(hostname,{allowPrivateDomains:true});
  const domain=!isIP(hostname)&&!/(^|\.)(arpa|local|localhost|lan|home|internal)$/.test(hostname)&&(parsed.isIcann||parsed.isPrivate)?parsed.domain:null;
  // Client display names are mutable enrichment and deliberately excluded from identity.
  const immutable={time:formatNs(ns),question:entry.question,client:entry.client,client_id:entry.client_id??null};
  for(const field of ['reason','status','answer','original_answer','rules','service_name','upstream','elapsedMs','cached','dnssec'])if(entry[field]!==undefined)immutable[field]=entry[field];
  const identity=createHash('sha256').update(canonical(immutable)).digest('hex');
  return {identity,preciseTime:entry.time,timeMs:Number(ns/1000000n),domain:domain??null,hostname,client:entry.client_id||entry.client,clientName:typeof entry.client_info?.name==='string'?entry.client_info.name:null,blocked:entry.reason.startsWith('Filtered'),reason:entry.reason,...latency(entry)};
}
// A PostgreSQL failure must not surface query text through the panel status.
const publicError=error=>typeof error?.status==='number'||error?.expose===true?error.message:'A coleta não pôde ser concluída por um erro interno.';

/**
 * v0.107.79 accepts older_than + offset independently. Hold older_than fixed at
 * newest+1ns and page with offset, retaining all equal-time records. Recount each
 * immutable fingerprint's occurrences from the anchored head every run; stage
 * each page durably with its checkpoint and merge atomically after verification.
 * Resume staged pages only after verifying the same anchored first page. After
 * backfill, stop five minutes before the previous high watermark; this revisits
 * complete equal-time groups and catches late entries and extra duplicates.
 * No source ID/snapshot exists: delayed records, log clearing/rotation or changed
 * records can still change the remote set. Entries backdated beyond the overlap
 * can be missed. This is not a promise of exact-once import or a source snapshot.
 */
export function createSync({db,resolver,retentionDays=90,pageSize=1000,maxPages=500,overlapMs=5*60000,catalogRefreshMs=86400000,now=()=>new Date()}){
  let job=null;
  let state={lastSuccess:null,lastError:null,complete:false,gaps:[]};
  const status=async()=>{const coverage=await db.coverage();return {running:!!job,lastSuccess:state.lastSuccess,lastError:state.lastError,importedCount:coverage.importedCount,oldestQuery:coverage.oldestMs===null?null:new Date(coverage.oldestMs).toISOString(),latestQuery:coverage.latestMs===null?null:new Date(coverage.latestMs).toISOString(),complete:state.complete,gaps:state.gaps};};
  const save=(executor=db)=>db.setState('sync',state,executor);
  async function collect(){
    let metadata=null,catalog=null;
    try{
      // Initial status writes, retention and helper reads all belong to the same
      // failure domain so a transient database error still reaches lastError.
      state={...(await db.getState('sync',state)),complete:false,lastError:null};await save();
      const cutoff=now().getTime()-retentionDays*86400000;await db.retain(cutoff);
      metadata=resolver.clients?.().then(async data=>{
        const directory={};for(const client of data.auto_clients??[])if(typeof client.ip==='string'&&typeof client.name==='string')directory[client.ip]=client.name;
        for(const client of data.clients??[])for(const id of client.ids??[])if(typeof id==='string'&&typeof client.name==='string')directory[id]=client.name;
        await db.setState('clientDirectory',directory);
      }).catch(()=>{});
      // App catalog changes rarely: refresh at most daily and keep the previous one on failure.
      const catalogAt=(await db.getState('serviceCatalog'))?.catalogAt;
      catalog=resolver.blockedServices&&(!catalogAt||now().getTime()-Date.parse(catalogAt)>=catalogRefreshMs)?resolver.blockedServices().then(list=>db.setState('serviceCatalog',buildServiceCatalog(list,now().toISOString()))).catch(()=>{}):null;
      // Status refresh runs independently so an unavailable auxiliary endpoint
      // cannot suppress readable query history.
      resolver.status?.().catch(()=>{});
      for(let attempt=0;attempt<3;attempt++){
        let checkpoint=attempt===0?await db.getState('syncCheckpoint'):null,first=null;
        if(checkpoint&&!checkpoint.completed&&checkpoint.firstSignature&&checkpoint.pageSize===pageSize&&checkpoint.retentionDays===retentionDays){
          first=await resolver.querylog({older_than:checkpoint.anchor,offset:0,limit:pageSize});
          if(canonical(first.data.map(normalize))!==checkpoint.firstSignature)checkpoint=null;
        }else checkpoint=null;
        if(!checkpoint){
          await db.beginStage();
          const head=await resolver.querylog({offset:0,limit:pageSize});
          if(head.data.length===0){
            const historyGaps=[...new Set([...(state.historyGaps??[]),'O resolvedor DNS não retornou consultas disponíveis.'])];
            state={...state,lastSuccess:now().toISOString(),lastError:null,complete:true,gaps:historyGaps,historyGaps};
            await db.transaction(async client=>{await db.setState('syncCheckpoint',{offset:0,completed:true,updatedAt:now().toISOString()},client);await save(client);});return;
          }
          const anchor=formatNs(head.data.map(row=>timestampNs(row.time)).reduce((a,b)=>a>b?a:b)+1n);
          first=await resolver.querylog({older_than:anchor,offset:0,limit:pageSize});
          const previousWatermark=state.retentionDays===retentionDays?(state.watermark??null):null;
          // Re-read the overlap only: existing rows keep their latency and get missing fields via the upsert.
          const lowerBound=previousWatermark?Math.max(cutoff,Number(timestampNs(previousWatermark)/1000000n)-overlapMs):cutoff;
          checkpoint={anchor,offset:0,pageSize,retentionDays,firstSignature:canonical(first.data.map(normalize)),lowerBound,oldest:null,previousWatermark,completed:false};
        }
        const {anchor,firstSignature}=checkpoint;
        let {offset,oldest}=checkpoint,done=false;
        const lowerBound=Math.max(checkpoint.lowerBound,cutoff);
        for(let page=0;page<maxPages;page++){
          const data=offset===0?first:await resolver.querylog({older_than:anchor,offset,limit:pageSize});
          if(data.data.length>pageSize)throw new Error('O resolvedor DNS ignorou o limite de paginação.');
          const rows=data.data.map(normalize);
          if(rows.length){
            // One grouped read for every distinct identity in the page; the map adds
            // earlier pages' staged counts and numbering within this page, in order.
            const staged=await db.stageOccurrences([...new Set(rows.map(row=>row.identity))]),pageOccurrences=new Map();
            for(const row of rows){row.occurrence=(pageOccurrences.get(row.identity)??staged.get(row.identity)??0)+1;pageOccurrences.set(row.identity,row.occurrence);oldest=oldest===null?row.timeMs:Math.min(oldest,row.timeMs);}
          }
          offset+=rows.length;
          checkpoint={...checkpoint,offset,oldest,updatedAt:now().toISOString()};
          await db.stagePage(rows.filter(row=>row.timeMs>=lowerBound),checkpoint);
          if(rows.length<pageSize||rows.every(row=>row.timeMs<lowerBound)){done=true;break;}
        }
        if(!done)throw new Error('A coleta atingiu o limite de páginas desta execução. O checkpoint será retomado na próxima tentativa; verifique possível paginação sem progresso se o problema persistir.');
        const verify=await resolver.querylog({older_than:anchor,offset:0,limit:pageSize});
        if(canonical(verify.data.map(normalize))!==firstSignature){if(attempt<2)continue;throw new Error('O histórico do resolvedor DNS mudou durante a coleta. Uma nova tentativa será feita.');}
        const historyGaps=[...(state.historyGaps??[])];
        if(!checkpoint.previousWatermark&&(oldest===null||oldest>cutoff))historyGaps.push('A cobertura começa no histórico ainda disponível no resolvedor DNS; consultas anteriores não puderam ser recuperadas.');
        if(checkpoint.previousWatermark&&oldest!==null&&oldest>Number(timestampNs(checkpoint.previousWatermark)/1000000n))historyGaps.push(`O histórico remoto já não cobre o intervalo após ${checkpoint.previousWatermark}; pode haver consultas perdidas durante a interrupção.`);
        const gaps=[...new Set(historyGaps)].slice(-20);
        state={...state,lastSuccess:now().toISOString(),lastError:null,complete:true,gaps,historyGaps:gaps,retentionDays,watermark:formatNs(timestampNs(anchor)-1n)};
        await db.commitStage({...checkpoint,completed:true,updatedAt:now().toISOString()},state,cutoff);return;
      }
    }catch(error){
      state={...state,complete:false,lastError:publicError(error),gaps:[...new Set([...(state.historyGaps??[]),'A última coleta não foi concluída; pode haver consultas ainda não importadas.'])]};
      // A failing status write must not hide the original collection error.
      try{await save();}catch{}
      throw error;
    }finally{
      // Drain helpers already started, including when the failure happened before
      // they were awaited, so the next run cannot inherit background work.
      if(metadata)await metadata;
      if(catalog)await catalog;
    }
  }
  return {status,run(){if(job)return job;job=collect().finally(()=>{job=null;});return job;},async close(){await job?.catch(()=>{});}};
}
