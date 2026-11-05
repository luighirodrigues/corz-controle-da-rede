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
  return {insights,latency,hiddenDomains};
}
