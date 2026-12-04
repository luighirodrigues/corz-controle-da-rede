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
const count=value=>value===null||value===undefined?null:Number(value);

export function createInsights({query,filter,getState,names}){
  const hiddenDomains=async()=>(await getState('hiddenDomains',null))??[...DEFAULT_HIDDEN_DOMAINS];
  const bounds=(filters,now)=>{const base=filter(filters,now);return {...base,period:{from:iso(base.from),to:iso(base.to)}};};

  async function insights(filters={},now=new Date()){
    const {where,args,period:range,hours}=bounds(filters,now);
    const showHidden=filters.showHidden==='1'||filters.showHidden==='true'||filters.showHidden===true;
    const hidden=await hiddenDomains(),catalog=await getState('serviceCatalog',{domains:{},icons:{}});
    const rows=(await query(`SELECT domain,hostname,COUNT(*) queries FROM queries WHERE ${where} AND domain IS NOT NULL GROUP BY domain,hostname`,args)).rows;
    const perDomain=new Map(),perApp=new Map(),hiddenDomainSet=new Set();let total=0,hiddenQueries=0,identified=0;
    for(const row of rows){
      const queries=Number(row.queries);
      if(isHidden(row.domain,hidden)){hiddenQueries+=queries;hiddenDomainSet.add(row.domain);if(!showHidden)continue;}
      total+=queries;perDomain.set(row.domain,(perDomain.get(row.domain)??0)+queries);
      const service=matchService(row.hostname,catalog);
      if(service){identified+=queries;const entry=perApp.get(service.id)??{id:service.id,name:service.name,queries:0};entry.queries+=queries;perApp.set(service.id,entry);}
    }
    const top=(entries,limit)=>[...entries].sort((a,b)=>b.queries-a.queries||String(a.domain??a.name).localeCompare(String(b.domain??b.name))).slice(0,limit);
    const siteItems=top([...perDomain].map(([domain,queries])=>({domain,queries})),5);
    const appItems=top([...perApp.values()],5).map(item=>({...item,icon:catalog.icons?.[item.id]?`data:image/svg+xml;base64,${catalog.icons[item.id]}`:null}));
    const sum=items=>items.reduce((value,item)=>value+item.queries,0);
    const nameOf=await names();
    const devices=(await query(`SELECT client id,MAX(client_name) name,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked FROM queries WHERE ${where} GROUP BY client ORDER BY queries DESC,client ASC LIMIT 10`,args)).rows.map(row=>({id:row.id,name:nameOf(row.id,row.name),queries:Number(row.queries),blocked:Number(row.blocked)}));
    // The heatmap shows whole days, so it ignores the time-of-day window.
    const day=bounds({...filters,hourFrom:undefined,hourTo:undefined},now);
    const heatmap=(await query(`SELECT ((time_ms-10800000)/86400000+4)%7 weekday,((time_ms-10800000)/3600000)%24 "hour",COUNT(*) queries FROM queries WHERE ${day.where} GROUP BY 1,2 ORDER BY 1,2`,day.args)).rows.map(row=>({weekday:Number(row.weekday),hour:Number(row.hour),queries:Number(row.queries)}));
    return {
      period:range,window:hours,
      sites:{items:siteItems,others:total-sum(siteItems),total,hidden:{queries:hiddenQueries,domains:hiddenDomainSet.size,applied:!showHidden}},
      apps:{items:appItems,others:identified-sum(appItems),identified,identifiedPct:total?round(identified*100/total,1):0},
      devices,heatmap
    };
  }

  const UNCACHED='blocked=0 AND cached=0 AND upstream IS NOT NULL AND elapsed_ms IS NOT NULL';
  async function latency(filters={},now=new Date()){
    const {where,args,from,to,period:range}=bounds(filters,now);
    const all=(await query(`SELECT COUNT(elapsed_ms) n,AVG(elapsed_ms) avg,COUNT(*) FILTER (WHERE cached = 1) cached FROM queries WHERE ${where} AND elapsed_ms IS NOT NULL`,args)).rows[0];
    const cold=(await query(`SELECT COUNT(*) n,AVG(elapsed_ms) avg FROM queries WHERE ${where} AND ${UNCACHED}`,args)).rows[0];
    const coldCount=Number(cold.n);
    const p95=coldCount?(await query(`SELECT elapsed_ms v FROM queries WHERE ${where} AND ${UNCACHED} ORDER BY elapsed_ms LIMIT 1 OFFSET $${args.length+1}`,[...args,Math.min(coldCount-1,Math.floor(coldCount*0.95))])).rows[0].v:null;
    const interval=to-from<=2*86400000?3600000:86400000;
    const buckets=new Map((await query(`SELECT ((time_ms - $${args.length+1}) / $${args.length+2})::bigint bucket,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} GROUP BY 1`,[...args,from,interval])).rows.map(row=>[Number(row.bucket),row]));
    const series=[];for(let index=0;from+index*interval<to;index++){const row=buckets.get(index);series.push({time:iso(from+index*interval),avgMs:round(row?.avg),queries:count(row?.queries)??0});}
    const upstreams=(await query(`SELECT upstream,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} GROUP BY upstream ORDER BY queries DESC,upstream ASC LIMIT 20`,args)).rows.map(row=>({upstream:row.upstream,avgMs:round(row.avg),queries:Number(row.queries)}));
    const slowDomains=(await query(`SELECT domain,AVG(elapsed_ms) avg,COUNT(*) queries FROM queries WHERE ${where} AND ${UNCACHED} AND domain IS NOT NULL GROUP BY domain HAVING COUNT(*)>=20 ORDER BY avg DESC,domain ASC LIMIT 10`,args)).rows.map(row=>({domain:row.domain,avgMs:round(row.avg),queries:Number(row.queries)}));
    const first=count((await query('SELECT MIN(time_ms) t FROM queries WHERE elapsed_ms IS NOT NULL')).rows[0].t);
    return {period:range,availableFrom:first===null?null:iso(first),
      summary:{avgMs:round(cold.avg),p95Ms:round(p95),cachedPct:Number(all.n)?round(Number(all.cached)*100/Number(all.n),1):null,avgAllMs:round(all.avg),upstreamQueries:coldCount},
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
  async function loadActivity(base,showHidden){
    const rows=(await query(`SELECT domain,(time_ms / ${BUCKET_MS})::bigint bucket,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,MIN(time_ms) first_ms,MAX(time_ms) last_ms FROM queries WHERE ${base.where} AND domain IS NOT NULL GROUP BY domain,(time_ms / ${BUCKET_MS})::bigint`,base.args)).rows;
    const hidden=showHidden?null:await hiddenDomains(),memo=new Map();
    const skip=domain=>{if(!hidden)return false;let value=memo.get(domain);if(value===undefined){value=isHidden(domain,hidden);memo.set(domain,value);}return value;};
    const buckets=new Map(),domains=new Map();let queries=0,blocked=0;
    for(const row of rows){
      if(skip(row.domain))continue;
      const bucketNumber=Number(row.bucket),queries_=Number(row.queries),blocked_=Number(row.blocked),firstMs=Number(row.first_ms),lastMs=Number(row.last_ms);
      queries+=queries_;blocked+=blocked_;
      const bucket=buckets.get(bucketNumber)??{queries:0,firstMs:Infinity,lastMs:-Infinity,domains:new Map()};
      bucket.queries+=queries_;bucket.firstMs=Math.min(bucket.firstMs,firstMs);bucket.lastMs=Math.max(bucket.lastMs,lastMs);bucket.domains.set(row.domain,queries_);buckets.set(bucketNumber,bucket);
      const domain=domains.get(row.domain)??{domain:row.domain,queries:0,blocked:0,buckets:new Map()};
      domain.queries+=queries_;domain.blocked+=blocked_;domain.buckets.set(bucketNumber,{queries:queries_,firstMs,lastMs});domains.set(row.domain,domain);
    }
    return {buckets,domains,queries,blocked};
  }
  const bySize=(a,b)=>b.activeMinutes-a.activeMinutes||b.queries-a.queries||a.domain.localeCompare(b.domain);

  /** Summary of a period plus one entry per calendar day (days without use included). Aggregated in SQL: a heavy user over 30 days has hundreds of thousands of rows. */
  async function clientActivity(filters={},now=new Date()){
    const client=requireClient(filters.client);
    const base=bounds({...filters,client},now);
    const perDomain=(await query(`SELECT domain,COUNT(*) queries,COALESCE(SUM(blocked),0) blocked,COUNT(DISTINCT (time_ms / ${BUCKET_MS})) buckets FROM queries WHERE ${base.where} AND domain IS NOT NULL GROUP BY domain`,base.args)).rows.map(row=>({domain:row.domain,queries:Number(row.queries),blocked:Number(row.blocked),buckets:Number(row.buckets)}));
    const hiddenList=wantsHidden(filters.showHidden)?null:await hiddenDomains();
    const hiddenPresent=hiddenList?perDomain.filter(row=>isHidden(row.domain,hiddenList)).map(row=>row.domain):[];
    const exclude=hiddenPresent.length?` AND domain NOT IN (SELECT unnest($${base.args.length+1}::text[]))`:'';
    const rows=(await query(`SELECT (time_ms / ${BUCKET_MS})::bigint bucket,COUNT(*) queries,MIN(time_ms) first_ms,MAX(time_ms) last_ms FROM queries WHERE ${base.where} AND domain IS NOT NULL${exclude} GROUP BY 1 ORDER BY 1`,[...base.args,...(exclude?[hiddenPresent]:[])])).rows.map(row=>({bucket:Number(row.bucket),queries:Number(row.queries),firstMs:Number(row.first_ms),lastMs:Number(row.last_ms)}));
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
  async function clientDay(filters={},now=new Date()){
    const client=requireClient(filters.client);
    const base=bounds({range:'custom',from:filters.date,to:filters.date,client},now);
    const {buckets,domains,queries,blocked}=await loadActivity(base,wantsHidden(filters.showHidden));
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
