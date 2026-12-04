import {domainToASCII} from 'node:url';
import {isIP} from 'node:net';
import {setTimeout as delay} from 'node:timers/promises';
import {parse} from 'tldts';
import {HttpError,badRequest} from './errors.mjs';

export function validateDomain(input){
  if(typeof input!=='string'||input.length>253||!input||/[\s\x00-\x1f/:@|^$#*]/.test(input))throw badRequest('Informe somente um domínio válido, sem protocolo, caminho ou curingas.');
  const domain=domainToASCII(input.replace(/\.$/,'').toLowerCase());
  if(!domain||domain.length>253||isIP(domain)||!domain.split('.').every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)))throw badRequest('Domínio inválido.');
  const result=parse(domain,{allowPrivateDomains:true});if(!result.domain||!(result.isIcann||result.isPrivate)||/(^|\.)(arpa|local|localhost|lan|home|internal)$/.test(domain))throw badRequest('Use um domínio público válido.');return domain;
}
export function simpleRuleDomain(rule){
  if(typeof rule!=='string'||rule.trim()!==rule)return null;
  const match=/^\|\|([^|^]+)\^$/.exec(rule);const raw=match?match[1]:rule;
  try{return validateDomain(raw);}catch{return null;}
}
const countRule=(rules,rule)=>rules.filter(value=>value===rule).length;
// Unexpected database errors must not expose SQL text through the UI status.
const publicError=error=>typeof error?.status==='number'?error.message:'Não foi possível consultar o estado local.';
export function createBlocks({db,resolver,pollIntervalMs=200,convergenceTimeoutMs=3000}){
  let queue=Promise.resolve();
  const serial=fn=>{const current=queue.then(fn);queue=current.catch(()=>{});return current;};
  const setAudit=(id,status,detail,executor=db)=>executor.query('UPDATE audit SET status=$1,detail=$2 WHERE id=$3',[status,detail,id]);
  // Identical occurrences have no IDs; after external duplication we cannot
  // identify the panel-created occurrence. Prefer unknown provenance to a
  // fabricated author, including after one of those occurrences is removed.
  const cache=rules=>db.transaction(async client=>{
    await db.setState('rulesCache',rules,client);
    await db.setState('rulesCacheAt',new Date().toISOString(),client);
    for(const row of (await client.query('SELECT rule FROM managed_rules')).rows)if(countRule(rules,row.rule)!==1)await client.query('DELETE FROM managed_rules WHERE rule=$1',[row.rule]);
  }).then(()=>rules);
  const markManaged=async(audit,client)=>{if(audit.action==='block'&&audit.expected_count>audit.baseline_count&&countRule(await db.getState('rulesCache',[],client),audit.rule)===1)await client.query('INSERT INTO managed_rules(rule,domain,created_at,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(rule) DO NOTHING',[audit.rule,audit.domain,audit.created_at,audit.actor]);};
  async function converge(domain,blocked){
    const end=Date.now()+convergenceTimeoutMs;let last=null;
    while(!last||Date.now()<end){
      try{const main=await resolver.checkHost(domain,{timeoutMs:Math.max(1,end-Date.now())});const sub=await resolver.checkHost(`corz-check.${domain}`,{timeoutMs:Math.max(1,end-Date.now())});last={matches:main.blocked===blocked&&sub.blocked===blocked,stillBlocked:main.blocked||sub.blocked};if(last.matches)return last;}
      catch(error){if(last)return last;throw error;}
      // Do not issue a final 1ms request that discards a valid observation.
      if(end-Date.now()<=pollIntervalMs)break;await delay(pollIntervalMs);
    }
    return last;
  }
  async function reconcile(rules){
    for(const row of (await db.query("SELECT * FROM audit WHERE status='pending' ORDER BY id")).rows){
      const count=countRule(rules,row.rule),saved=row.action==='block'?count>=row.expected_count:count<=row.expected_count;
      if(!saved){await setAudit(row.id,'failed','A reconciliação não encontrou a alteração esperada na lista de regras.');continue;}
      try{const check=await converge(row.domain,row.action==='block');if(row.action==='unblock'||check.matches){await db.transaction(async client=>{await setAudit(row.id,'confirmed',row.action==='unblock'&&check.stillBlocked?'Regra removida; o domínio ainda aparece bloqueado. O filtro pode estar atualizando ou haver outras regras/listas.':'Alteração confirmada após reconciliação.',client);await markManaged(row,client);});}}catch{/* Keep the durable attempt pending until the next readable check. */}
    }
  }
  const listing=async(rules,stale,error)=>{
    const managed=new Map((await db.query('SELECT * FROM managed_rules')).rows.map(row=>[row.rule,row]));let otherRulesCount=0;const items=[];
    for(const rule of rules){const domain=simpleRuleDomain(rule);if(!domain){otherRulesCount++;continue;}const author=managed.get(rule);items.push({domain,rule,managed:!!author,createdAt:author?.created_at??null,createdBy:author?.created_by??null});}
    return {items,otherRulesCount,stale,error};
  };
  async function change(action,input,exactRule,actor){
    const domain=validateDomain(input);
    if(action==='unblock'&&(simpleRuleDomain(exactRule)!==domain))throw badRequest('Escolha uma regra global simples correspondente ao domínio.');
    let current=await cache(await resolver.rules());await reconcile(current);
    if((await db.query("SELECT id FROM audit WHERE domain=$1 AND status='pending' LIMIT 1",[domain])).rowCount)throw new HttpError(409,'Há uma tentativa pendente para este domínio. Aguarde a confirmação e atualize os bloqueios antes de tentar novamente.');
    // Narrow the native UI race window. the resolver has no conditional update/CAS;
    // a native edit after this reread can still race with whole-list replacement.
    let stable=false;for(let attempt=0;attempt<3;attempt++){const fresh=await resolver.rules();if(JSON.stringify(current)===JSON.stringify(fresh)){stable=true;break;}current=await cache(fresh);}
    if(!stable)throw new HttpError(409,'As regras mudaram durante a operação. Atualize e tente novamente.');
    const rule=action==='block'?`||${domain}^`:exactRule;
    const baseline=countRule(current,rule);
    if(action==='unblock'&&!baseline)throw new HttpError(409,'A regra selecionada já foi removida. Atualize a lista.');
    const expected=action==='block'?Math.max(1,baseline):baseline-1;
    const desired=[...current];if(action==='block'&&!baseline)desired.push(rule);if(action==='unblock')desired.splice(desired.indexOf(rule),1);
    const audit=(await db.query("INSERT INTO audit(action,domain,rule,actor,status,created_at,detail,baseline_count,expected_count) VALUES($1,$2,$3,$4,'pending',$5,$6,$7,$8) RETURNING *",[action,domain,rule,actor.name,new Date().toISOString(),'Tentativa registrada; aguardando confirmação externa.',baseline,expected])).rows[0];
    let writeError=null;
    if(JSON.stringify(current)!==JSON.stringify(desired))try{await resolver.setRules(desired);}catch(error){writeError=error;}
    let after;
    try{after=await cache(await resolver.rules());}catch{await setAudit(audit.id,'pending','Não foi possível confirmar a lista após o envio; reconciliação pendente.');throw new HttpError(502,'A gravação ficou pendente de confirmação. Atualize os bloqueios antes de tentar novamente.');}
    const saved=countRule(after,rule)===expected;
    if(!saved){await setAudit(audit.id,'failed',writeError?'A gravação falhou e a alteração não foi encontrada.':'A lista mudou durante a gravação; a alteração não foi confirmada.');throw new HttpError(502,'A alteração não foi confirmada no resolvedor DNS. Atualize a lista.');}
    // A native writer changing unrelated rules after our write is preserved on
    // subsequent operations; report the observed outcome, never retry blindly.
    try{
      const check=await converge(domain,action==='block');
      const confirmed=action==='unblock'||check.matches;
      const message=confirmed?(action==='block'?'Domínio e subdomínios bloqueados.':check.stillBlocked?'Regra removida; o domínio ainda aparece bloqueado. O filtro pode estar atualizando ou haver outras regras/listas.':'Regra removida e desbloqueio confirmado.'):'Regra salva; o filtro ainda não confirmou o bloqueio. A tentativa permanece pendente.';
      await db.transaction(async client=>{await setAudit(audit.id,confirmed?'confirmed':'pending',message,client);if(confirmed)await markManaged(audit,client);});
      return {message,confirmed,domain,stillBlocked:check.stillBlocked};
    }catch(error){await setAudit(audit.id,'pending','Regra salva, mas a verificação do filtro está indisponível. Reconciliação pendente.');return {message:'Regra salva; verificação do filtro pendente. Atualize os bloqueios antes de tentar novamente.',confirmed:false,domain,stillBlocked:null};}
  }
  return {
    cachedDomains(rules=[]){return new Set(rules.map(simpleRuleDomain).filter(Boolean));},
    list(){return serial(async()=>{try{const rules=await cache(await resolver.rules());await reconcile(rules);return await listing(rules,false,null);}catch(error){return listing(await db.getState('rulesCache',[]),true,publicError(error));}});},
    add(domain,actor){return serial(()=>change('block',domain,null,actor));},
    remove(domain,rule,actor){return serial(()=>change('unblock',domain,rule,actor));},
    async close(){await queue;}
  };
}
