import { useState } from 'react';
import { Globe, History, Plus, ShieldCheck, ShieldBan, Undo2 } from 'lucide-react';
import { dateTime, number } from '../api';
import { useResource } from '../hooks';
import { Empty, ErrorBox, Loading, SearchField } from '../components';

const actions = { block: 'Bloqueio', unblock: 'Desbloqueio' };
const statuses = { pending: 'Pendente', confirmed: 'Confirmado', failed: 'Falhou' };

export default function Blocks({ revision, admin, onBlock, onManual, blocksResource }) {
  const [search, setSearch] = useState('');
  const resource = blocksResource;
  const audit = useResource('/audit', revision);
  const data = resource.data;
  const rows = (data?.items ?? []).filter((item) => item.domain.toLowerCase().includes(search.toLowerCase()));
  return <>
    <div className="blocks-summary"><span className="summary-symbol"><ShieldBan size={25}/></span><div><strong>{data ? number(data.items.length) : '—'} domínios com regra manual</strong><p>Cada regra inclui o domínio e seus subdomínios.</p></div>{admin ? <button className="button button-primary" onClick={onManual}><Plus size={17}/>Bloquear domínio</button> : null}</div>
    <section className="panel"><div className="list-toolbar"><SearchField value={search} onChange={setSearch} placeholder="Buscar nos bloqueados…"/><span className="count-label">{number(rows.length)} domínios</span></div>
      <ErrorBox error={resource.error || (data?.stale ? data.error || 'O AdGuard está indisponível. Esta lista pode estar desatualizada.' : null)} onRetry={resource.retry}/>
      {!data && resource.loading ? <Loading/> : data ? <>{rows.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Domínio bloqueado</th><th>Origem</th><th>Bloqueado por</th><th>Data do bloqueio</th>{admin ? <th className="align-right">Ação</th> : null}</tr></thead><tbody>{rows.map((item, index) => <tr key={`${item.rule}-${index}`}><td><div className="domain-cell"><Globe size={17} className="muted"/><strong className="domain-text">{item.domain}</strong></div></td><td><span className={`badge ${item.managed ? 'badge-blue' : 'badge-neutral'}`}>{item.managed ? 'Painel Corz' : 'AdGuard'}</span></td><td>{item.createdBy || 'Não registrado'}</td><td className="date-cell">{dateTime(item.createdAt)}</td>{admin ? <td className="align-right"><button className="table-action" disabled={data.stale} onClick={() => onBlock({ ...item, action: 'unblock' })}><Undo2 size={14}/>Desbloquear</button></td> : null}</tr>)}</tbody></table></div> : <Empty title={search ? 'Nenhum resultado' : 'Nenhum domínio bloqueado manualmente'} icon={ShieldCheck}>{search ? 'Experimente outro termo na busca.' : admin ? 'Use “Bloquear domínio” para criar uma regra para a rede.' : 'Os bloqueios criados pelo administrador aparecerão aqui.'}</Empty>}</> : null}
      {data?.otherRulesCount ? <div className="panel-note">{number(data.otherRulesCount)} outras regras do AdGuard foram preservadas. Gerencie regras avançadas, exceções e listas na interface do AdGuard.</div> : null}
    </section>
    <section className="panel audit-panel"><div className="panel-heading"><div><h2><History size={19}/>Histórico de alterações</h2><p>Últimas ações de bloqueio e desbloqueio feitas pelo painel</p></div></div><ErrorBox error={audit.error} onRetry={audit.retry}/>{!audit.data && audit.loading ? <Loading/> : audit.data?.items.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Ação</th><th>Domínio</th><th>Usuário</th><th>Data</th><th>Resultado</th></tr></thead><tbody>{audit.data.items.map((item) => <tr key={item.id}><td>{actions[item.action] || item.action}</td><td className="domain-text">{item.domain}</td><td>{item.actor || 'Não registrado'}</td><td className="date-cell">{dateTime(item.createdAt)}</td><td><span title={item.detail || undefined} className={`badge ${item.status === 'confirmed' ? 'badge-green' : item.status === 'failed' ? 'badge-red' : 'badge-amber'}`}>{statuses[item.status] || item.status}</span>{item.status !== 'confirmed' && item.detail ? <span className="audit-detail">{item.detail}</span> : null}</td></tr>)}</tbody></table></div> : audit.data ? <Empty title="O histórico começa na primeira alteração" icon={History}>As ações feitas aqui ficam registradas com usuário, data e resultado.</Empty> : null}</section>
    <p className="data-note">Regras anteriores ou criadas diretamente no AdGuard não têm autoria registrada neste painel.</p>
  </>;
}
