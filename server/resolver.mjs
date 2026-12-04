import {HttpError} from './errors.mjs';
export function createResolver(config) {
  const authorization=`Basic ${Buffer.from(`${config.resolverUsername}:${config.resolverPassword}`).toString('base64')}`;
  const base=`${config.resolverUrl.replace(/\/$/,'')}/control/`;
  let closed=false;const controllers=new Set();
  let connection={connected:false,version:null,protectionEnabled:null,error:'Aguardando conexão com o resolvedor DNS.'},statusAt=0,statusJob=null;
  async function request(path,{method='GET',body,timeoutMs=config.requestTimeoutMs??8000}={}){
    if(closed)throw new HttpError(503,'O serviço está sendo encerrado.');
    const controller=new AbortController();controllers.add(controller);
    let response,text;try{response=await fetch(new URL(path,base),{method,headers:{authorization,accept:'application/json',...(body===undefined?{}:{'content-type':'application/json'})},body:body===undefined?undefined:JSON.stringify(body),signal:AbortSignal.any([controller.signal,AbortSignal.timeout(timeoutMs)]),redirect:'error'});const chunks=[];let bytes=0;for await(const chunk of response.body){bytes+=chunk.byteLength;if(bytes>(config.maxResponseBytes??20*1024*1024)){controller.abort();throw new HttpError(502,'Resposta do resolvedor DNS excedeu o limite.');}chunks.push(chunk);}text=Buffer.concat(chunks).toString('utf8');}catch(error){if(error instanceof HttpError)throw error;throw new HttpError(502,'Não foi possível conectar ao resolvedor DNS (rede ou tempo limite).');}finally{controllers.delete(controller);}
    if(!response.ok)throw new HttpError(502,`O resolvedor DNS respondeu com erro HTTP ${response.status}.`);
    if(text.length>20*1024*1024)throw new HttpError(502,'Resposta do resolvedor DNS excedeu o limite.');
    if(!text.trim())return null;try{return JSON.parse(text);}catch{throw new HttpError(502,'Resposta inválida do resolvedor DNS.');}
  }
  const array=(data,key)=>{if(!data||!Array.isArray(data[key]))throw new HttpError(502,'Resposta incompatível do resolvedor DNS.');return data[key];};
  return {request,
    close(){closed=true;for(const controller of controllers)controller.abort();},
    status(){if(statusJob)return statusJob;statusJob=(async()=>{try{const data=await request('status');if(typeof data?.version!=='string'||typeof data.protection_enabled!=='boolean')throw new HttpError(502,'Status inválido do resolvedor DNS.');connection={connected:true,version:data.version,protectionEnabled:data.protection_enabled,error:null};statusAt=Date.now();return data;}catch(error){connection={...connection,connected:false,error:error.message};statusAt=Date.now();throw error;}finally{statusJob=null;}})();return statusJob;},
    connectionStatus(){return {...connection};},
    refreshStatus(){if(Date.now()-statusAt>20000&&!statusJob)this.status().catch(()=>{});},
    async querylog(params={}){const search=new URLSearchParams(Object.entries(params).map(([key,value])=>[key,String(value)]));const data=await request(`querylog?${search}`);array(data,'data');if(data.oldest!==undefined&&typeof data.oldest!=='string')throw new HttpError(502,'Cursor inválido do resolvedor DNS.');return data;},
    async rules(){const data=await request('filtering/status');const rules=array(data,'user_rules');if(rules.some(rule=>typeof rule!=='string'))throw new HttpError(502,'Regras inválidas do resolvedor DNS.');return rules;},
    setRules(rules){return request('filtering/set_rules',{method:'POST',body:{rules}});},
    async checkHost(domain,options={}){const data=await request(`filtering/check_host?name=${encodeURIComponent(domain)}&qtype=A`,options);if(typeof data?.reason!=='string')throw new HttpError(502,'Verificação de filtro inválida.');return {blocked:data.reason.startsWith('Filtered'),reason:data.reason};},
    async blockedServices(){const data=await request('blocked_services/all');const list=array(data,'blocked_services');if(list.some(item=>!item||typeof item.id!=='string'||typeof item.name!=='string'||!Array.isArray(item.rules)||item.rules.some(rule=>typeof rule!=='string')))throw new HttpError(502,'Catálogo de serviços inválido do resolvedor DNS.');return list;},
    async clients(){const data=await request('clients');if(!data||!(data.clients===null||Array.isArray(data.clients))||!(data.auto_clients===undefined||Array.isArray(data.auto_clients)))throw new HttpError(502,'Clientes inválidos do resolvedor DNS.');return data;}
  };
}
