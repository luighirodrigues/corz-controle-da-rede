import {isIP} from 'node:net';
import {domainToASCII} from 'node:url';
import {parse} from 'tldts';
import {badRequest} from './errors.mjs';

export const DEFAULT_HIDDEN_DOMAINS=['googleapis.com','gstatic.com','apple.com','icloud.com','microsoft.com','windowsupdate.com','msftconnecttest.com','akamaiedge.net'];
const RULE=/^\|\|([a-z0-9.-]+)\^$/;
const ICON_MAX=30000;

/** Hidden entries match the stored registrable domain or any subdomain of it (googleapis.com is a private suffix, so rows hold fonts.googleapis.com). */
export const isHidden=(domain,hidden)=>hidden.some(entry=>domain===entry||domain.endsWith(`.${entry}`));

export function validateHiddenDomains(items){
  if(!Array.isArray(items)||items.length>200)throw badRequest('Informe até 200 domínios.');
  const seen=new Set();
  for(const item of items){
    if(typeof item!=='string'||item.length<1||item.length>253||item!==item.toLowerCase()||domainToASCII(item)!==item||isIP(item)||!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(item))throw badRequest('Domínio oculto inválido: use minúsculas, sem protocolo ou caminho.');
    const result=parse(item,{allowPrivateDomains:true});
    // A bare ICANN suffix (co.uk) would hide an entire registry; private suffixes (googleapis.com) are intended.
    if(result.hostname!==item||!(result.isIcann||result.isPrivate)||(result.domain===null&&result.isIcann))throw badRequest(`Domínio oculto inválido: ${item}`);
    if(seen.has(item))throw badRequest(`Domínio repetido: ${item}`);
    seen.add(item);
  }
  return items;
}

/** blocked_services/all → {catalogAt, domains:{domain:{id,name}}, icons:{id:base64}}; only plain ||domain^ rules are used. */
export function buildServiceCatalog(services,at){
  const domains={},icons={};
  for(const service of services){
    for(const rule of service.rules){
      const match=RULE.exec(rule);
      if(!match||match[1].startsWith('.')||match[1].endsWith('.')||!match[1].includes('.'))continue;
      if(!(match[1] in domains))domains[match[1]]={id:service.id,name:service.name};
    }
    if(typeof service.icon_svg==='string'&&service.icon_svg.length>0&&service.icon_svg.length<=ICON_MAX&&/^[A-Za-z0-9+/]+=*$/.test(service.icon_svg)){
      const head=Buffer.from(service.icon_svg,'base64').toString('utf8',0,200).trimStart();
      if(head.startsWith('<svg')||head.startsWith('<?xml'))icons[service.id]=service.icon_svg;
    }
  }
  return {catalogAt:at,domains,icons};
}
export function matchService(hostname,catalog){
  const labels=hostname.split('.');
  for(let index=0;index<=labels.length-2;index++){const found=catalog.domains[labels.slice(index).join('.')];if(found)return found;}
  return null;
}

const round=(value,digits=2)=>value===null||value===undefined?null:Math.round(value*10**digits)/10**digits;
const iso=ms=>new Date(ms).toISOString();

export function createInsights({sql,filter,getState}){
  const hiddenDomains=()=>getState('hiddenDomains',null)??[...DEFAULT_HIDDEN_DOMAINS];
  const bounds=(filters,now)=>{const base=filter(filters,now);return {...base,period:{from:iso(base.from),to:iso(base.to)}};};

  function insights(filters={},now=new Date()){
    const {where,args,period,hours}=bounds(filters,now);
    const showHidden=filters.showHidden==='1'||filters.showHidden==='true'||filters.showHidden===true;
    const hidden=hiddenDomains(),catalog=getState('serviceCatalog',{domains:{},icons:{}});
    const rows=sql.prepare(`SELECT domain,hostname,COUNT(*) queries FROM queries WHERE ${where} AND domain IS NOT NULL GROUP BY domain,hostname`).all(...args);
    const perDomain=new Map(),perApp=new Map(),hiddenDomainSet=new Set();let total=0,hiddenQueries=0,identified=0;
    for(const row of rows){
      if(isHidden(row.domain,hidden)){hiddenQueries+=row.queries;hiddenDomainSet.add(row.domain);if(!showHidden)continue;}
      total+=row.queries;perDomain.set(row.domain,(perDomain.get(row.domain)??0)+row.queries);
      const service=matchService(row.hostname,catalog);
      if(service){identified+=row.queries;const entry=perApp.get(service.id)??{id:service.id,name:service.name,queries:0};entry.queries+=row.queries;perApp.set(service.id,entry);}
    }
    const top=(entries,limit)=>[...entries].sort((a,b)=>b.queries-a.queries||String(a.domain??a.name).localeCompare(String(b.domain??b.name))).slice(0,limit);
    const siteItems=top([...perDomain].map(([domain,queries])=>({domain,queries})),5);
    const appItems=top([...perApp.values()],5).map(item=>({...item,icon:catalog.icons?.[item.id]?`data:image/svg+xml;base64,${catalog.icons[item.id]}`:null}));
    const sum=items=>items.reduce((value,item)=>value+item.queries,0);
    const directory=getState('clientDirectory',{});
    const devices=sql.prepare(`SELECT client id,MAX(client_name) name,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked FROM queries WHERE ${where} GROUP BY client ORDER BY queries DESC,client ASC LIMIT 10`).all(...args).map(row=>({id:row.id,name:directory[row.id]||row.name||row.id,queries:row.queries,blocked:row.blocked}));
    // The heatmap shows whole days, so it ignores the time-of-day window.
    const day=bounds({...filters,hourFrom:undefined,hourTo:undefined},now);
    const heatmap=sql.prepare(`SELECT ((time_ms-10800000)/86400000+4)%7 weekday,((time_ms-10800000)/3600000)%24 hour,COUNT(*) queries FROM queries WHERE ${day.where} GROUP BY 1,2 ORDER BY 1,2`).all(...day.args).map(row=>({weekday:row.weekday,hour:row.hour,queries:row.queries}));
    return {
      period,window:hours,
      sites:{items:siteItems,others:total-sum(siteItems),total,hidden:{queries:hiddenQueries,domains:hiddenDomainSet.size,applied:!showHidden}},
      apps:{items:appItems,others:identified-sum(appItems),identified,identifiedPct:total?round(identified*100/total,1):0},
      devices,heatmap
    };
  }

  const UNCACHED='blocked=0 AND cached=0 AND upstream IS NOT NULL AND elapsed_ms IS NOT NULL';
  function latency(filters={},now=new Date()){
    const {where,args,from,to,period}=bounds(filters,now);
    const all=sql.prepare(`SELECT COUNT(elapsed_ms) n,AVG(elapsed_ms) avg,COALESCE(SUM(cached=1),0) cached FROM queries WHERE ${where} AND elapsed_ms IS NOT NULL`).get(...args);
    const cold=sql.prepare(`SELECT COUNT(*) n,AVG(elapsed_ms) avg FROM queries WHERE ${where} AND ${UNCACHED}`).get(...args);
    const p95=cold.n?sql.prepare(`SELECT elapsed_ms v FROM queries WHERE ${where} AND ${UNCACHED} ORDER BY elapsed_ms LIMIT 1 OFFSET ?`).get(...args,Math.min(cold.n-1,Math.floor(cold.n*0.95))).v:null;
    const interval=to-from<=2*86400000?3600000:86400000;
    const buckets=new Map(sql.prepare(`SELECT CAST((time_ms-?)/? AS INTEGER) bucket,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} GROUP BY bucket`).all(from,interval,...args).map(row=>[row.bucket,row]));
    const series=[];for(let index=0;from+index*interval<to;index++){const row=buckets.get(index);series.push({time:iso(from+index*interval),avgMs:round(row?.avg),queries:row?.queries??0});}
    const upstreams=sql.prepare(`SELECT upstream,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} GROUP BY upstream ORDER BY queries DESC,upstream ASC LIMIT 20`).all(...args).map(row=>({upstream:row.upstream,avgMs:round(row.avg),queries:row.queries}));
    const slowDomains=sql.prepare(`SELECT domain,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} AND domain IS NOT NULL GROUP BY domain HAVING COUNT(*)>=20 ORDER BY avg DESC,domain ASC LIMIT 10`).all(...args).map(row=>({domain:row.domain,avgMs:round(row.avg),queries:row.queries}));
    const first=sql.prepare('SELECT MIN(time_ms) t FROM queries WHERE elapsed_ms IS NOT NULL').get().t;
    return {period,availableFrom:first===null?null:iso(first),
      summary:{avgMs:round(cold.avg),p95Ms:round(p95),cachedPct:all.n?round(all.cached*100/all.n,1):null,avgAllMs:round(all.avg),upstreamQueries:cold.n},
      series,upstreams,slowDomains};
  }

  // ---- Per-user activity: 5-minute buckets, Brasilia = fixed UTC-3 (no daylight saving since 2019) ----
  const BUCKET_MS=300000,BUCKET_MINUTES=5,OFFSET_MS=10800000,DAY_MS=86400000,MAX_GAP_BUCKETS=3; // a pause of up to 2 empty buckets (10 min) keeps the session
  const localDay=ms=>Math.floor((ms-OFFSET_MS)/DAY_MS);
  const dayDate=index=>new Date(index*DAY_MS).toISOString().slice(0,10);
  const clock=ms=>new Date(ms-OFFSET_MS).toISOString().slice(11,16);
  const wantsHidden=value=>value==='1'||value==='true'||value===true;
  const requireClient=value=>{if(typeof value!=='string'||value.length<1||value.length>256)throw badRequest('Cliente inválido.');return value;};
  /** Splits sorted bucket numbers into sessions. */
  const sessionsOf=buckets=>{const sessions=[];for(const bucket of buckets){const last=sessions.at(-1);if(last&&bucket-last.at(-1)<=MAX_GAP_BUCKETS)last.push(bucket);else sessions.push([bucket]);}return sessions;};

  /** One grouped query; everything else (days, sites, sessions) is derived in JS. Hidden domains are skipped unless showHidden. */
  function loadActivity(base,showHidden){
    const rows=sql.prepare(`SELECT domain,time_ms/${BUCKET_MS} bucket,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,MIN(time_ms) firstMs,MAX(time_ms) lastMs FROM queries WHERE ${base.where} AND domain IS NOT NULL GROUP BY domain,bucket`).all(...base.args);
    const hidden=showHidden?null:hiddenDomains(),memo=new Map();
    const skip=domain=>{if(!hidden)return false;let value=memo.get(domain);if(value===undefined){value=isHidden(domain,hidden);memo.set(domain,value);}return value;};
    const buckets=new Map(),domains=new Map();let queries=0,blocked=0;
    for(const row of rows){
      if(skip(row.domain))continue;
      queries+=row.queries;blocked+=row.blocked;
      const bucket=buckets.get(row.bucket)??{queries:0,firstMs:Infinity,lastMs:-Infinity,domains:new Map()};
      bucket.queries+=row.queries;bucket.firstMs=Math.min(bucket.firstMs,row.firstMs);bucket.lastMs=Math.max(bucket.lastMs,row.lastMs);bucket.domains.set(row.domain,row.queries);buckets.set(row.bucket,bucket);
      const domain=domains.get(row.domain)??{domain:row.domain,queries:0,blocked:0,buckets:new Map()};
      domain.queries+=row.queries;domain.blocked+=row.blocked;domain.buckets.set(row.bucket,{queries:row.queries,firstMs:row.firstMs,lastMs:row.lastMs});domains.set(row.domain,domain);
    }
    return {buckets,domains,queries,blocked};
  }
  const bySize=(a,b)=>b.activeMinutes-a.activeMinutes||b.queries-a.queries||a.domain.localeCompare(b.domain);

  /** Summary of a period plus one entry per calendar day (days without use included). Aggregated in SQL: a heavy user over 30 days has hundreds of thousands of rows. */
  function clientActivity(filters={},now=new Date()){
    const client=requireClient(filters.client);
    const base=bounds({...filters,client},now);
    const perDomain=sql.prepare(`SELECT domain,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT time_ms/${BUCKET_MS}) buckets FROM queries WHERE ${base.where} AND domain IS NOT NULL GROUP BY domain`).all(...base.args);
    const hiddenList=wantsHidden(filters.showHidden)?null:hiddenDomains();
    const hiddenPresent=hiddenList?perDomain.filter(row=>isHidden(row.domain,hiddenList)).map(row=>row.domain):[];
    const exclude=hiddenPresent.length?' AND domain NOT IN (SELECT value FROM json_each(?))':'';
    const rows=sql.prepare(`SELECT time_ms/${BUCKET_MS} bucket,COUNT(*) queries,MIN(time_ms) firstMs,MAX(time_ms) lastMs FROM queries WHERE ${base.where} AND domain IS NOT NULL${exclude} GROUP BY bucket`).all(...base.args,...(exclude?[JSON.stringify(hiddenPresent)]:[]));
    const hiddenSet=new Set(hiddenPresent),visible=perDomain.filter(row=>!hiddenSet.has(row.domain));
    const perDay=new Map();let first=Infinity,last=-Infinity;
    for(const row of rows){
      const index=localDay(row.bucket*BUCKET_MS);
      const day=perDay.get(index)??{count:0,queries:0,firstMs:Infinity,lastMs:-Infinity};
      day.count++;day.queries+=row.queries;day.firstMs=Math.min(day.firstMs,row.firstMs);day.lastMs=Math.max(day.lastMs,row.lastMs);perDay.set(index,day);
      first=Math.min(first,row.firstMs);last=Math.max(last,row.lastMs);
    }
    const days=[];
    for(let index=localDay(base.from);index<=localDay(base.to-1);index++){
      const day=perDay.get(index);
      days.push({date:dayDate(index),first:day?clock(day.firstMs):null,last:day?clock(day.lastMs):null,activeMinutes:(day?.count??0)*BUCKET_MINUTES,queries:day?.queries??0});
    }
    const sites=visible.map(row=>({domain:row.domain,activeMinutes:row.buckets*BUCKET_MINUTES,queries:row.queries,blocked:row.blocked})).sort(bySize).slice(0,8);
    return {
      period:base.period,window:base.hours,
      summary:{queries:visible.reduce((sum,row)=>sum+row.queries,0),blocked:visible.reduce((sum,row)=>sum+row.blocked,0),activeMinutes:rows.length*BUCKET_MINUTES,activeDays:perDay.size,totalDays:days.length,firstSeen:rows.length?iso(first):null,lastSeen:rows.length?iso(last):null},
      days,sites
    };
  }

  /** Timeline of one local day. Ignores the time-of-day window on purpose: the timeline always shows the whole day. */
  function clientDay(filters={},now=new Date()){
    const client=requireClient(filters.client);
    const base=bounds({range:'custom',from:filters.date,to:filters.date,client},now);
    const {buckets,domains,queries,blocked}=loadActivity(base,wantsHidden(filters.showHidden));
    const general=sessionsOf([...buckets.keys()].sort((a,b)=>a-b)).map(session=>{
      const merged=new Map();let total=0;
      for(const bucket of session){const entry=buckets.get(bucket);total+=entry.queries;for(const [domain,count] of entry.domains)merged.set(domain,(merged.get(domain)??0)+count);}
      const top=[...merged].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,3).map(([domain])=>domain);
      return {start:clock(buckets.get(session[0]).firstMs),end:clock(buckets.get(session.at(-1)).lastMs),queries:total,top};
    });
    const ranked=[...domains.values()].map(item=>({...item,activeMinutes:item.buckets.size*BUCKET_MINUTES})).sort(bySize);
    const sites=ranked.slice(0,5).map(item=>({domain:item.domain,activeMinutes:item.activeMinutes,queries:item.queries,sessions:sessionsOf([...item.buckets.keys()].sort((a,b)=>a-b)).map(session=>({start:clock(item.buckets.get(session[0]).firstMs),end:clock(item.buckets.get(session.at(-1)).lastMs),queries:session.reduce((sum,bucket)=>sum+item.buckets.get(bucket).queries,0)}))}));
    const rest=new Set();for(const item of ranked.slice(5))for(const bucket of item.buckets.keys())rest.add(bucket);
    let first=Infinity,last=-Infinity;for(const entry of buckets.values()){first=Math.min(first,entry.firstMs);last=Math.max(last,entry.lastMs);}
    return {
      date:filters.date,from:base.period.from,to:base.period.to,
      summary:{first:buckets.size?clock(first):null,last:buckets.size?clock(last):null,activeMinutes:buckets.size*BUCKET_MINUTES,queries,blocked},
      general,sites,others:{domains:Math.max(0,ranked.length-5),activeMinutes:rest.size*BUCKET_MINUTES}
    };
  }
  return {insights,latency,hiddenDomains,clientActivity,clientDay};
}
