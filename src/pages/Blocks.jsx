import { useState } from 'react';
import { History, Plus, ShieldCheck } from 'lucide-react';
import { dateTime, number } from '../api';
import { useResource } from '../hooks';
import { Empty, ErrorBox, Loading, SearchField } from '../components';

const actions = { block: 'Bloqueio', unblock: 'Desbloqueio' };
const statuses = { pending: 'Pendente', confirmed: 'Confirmado', failed: 'Falhou' };

export default function Blocks({ revision, admin, onBlock, onManual, blocksResource: resource }) {
  const [search, setSearch] = useState('');
  const audit = useResource('/audit', revision);
  const data = resource.data;
  const rows = (data?.items ?? []).filter((item) => item.domain.toLowerCase().includes(search.toLowerCase()));
  return <>
    <section className="panel"><div className="list-toolbar"><SearchField value={search} onChange={setSearch} placeholder="Buscar bloqueado…"/>{admin ? <button className="button button-danger" onClick={onManual}><Plus size={17}/>Bloquear domínio</button> : null}</div>
      <ErrorBox error={resource.error || (data?.stale ? 'Lista desatualizada. Tente atualizar.' : null)} onRetry={resource.retry}/>
      {!data && resource.loading ? <Loading/> : data ? rows.length ? <div className="table-scroll"><table className="data-table blocked-list"><thead><tr><th>Domínio</th><th className="secondary-column">Por</th><th className="secondary-column">Quando</th>{admin ? <th className="align-right"><span className="sr-only">Ação</span></th> : null}</tr></thead><tbody>{rows.map((item, index) => <tr key={`${item.rule}-${index}`}><td><strong className="domain-text">{item.domain}</strong><span className="mobile-meta">{item.createdBy || 'Externo'}{item.createdAt ? ` · ${dateTime(item.createdAt)}` : ''}</span></td><td className="secondary-column">{item.createdBy || 'Externo'}</td><td className="date-cell secondary-column">{dateTime(item.createdAt)}</td>{admin ? <td className="align-right"><button className="table-action table-action-success" disabled={data.stale} onClick={() => onBlock({ ...item, action: 'unblock' })}>Desbloquear</button></td> : null}</tr>)}</tbody></table></div> : <Empty title={search ? 'Nenhum resultado' : 'Nenhum domínio bloqueado'} icon={ShieldCheck}/> : null}
      {data?.items.length ? <div className="list-count">{number(rows.length)} {rows.length === 1 ? 'domínio' : 'domínios'}</div> : null}
    </section>
    <details className="panel disclosure audit-panel"><summary><History size={17}/>Histórico</summary><ErrorBox error={audit.error} onRetry={audit.retry}/>{!audit.data && audit.loading ? <Loading/> : audit.data?.items.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Ação</th><th>Domínio</th><th>Usuário</th><th>Data</th><th>Resultado</th></tr></thead><tbody>{audit.data.items.map((item) => <tr key={item.id}><td>{actions[item.action] || item.action}</td><td className="domain-text">{item.domain}</td><td>{item.actor || '—'}</td><td className="date-cell">{dateTime(item.createdAt)}</td><td><span title={item.detail || undefined} className={`badge ${item.status === 'confirmed' ? 'badge-green' : item.status === 'failed' ? 'badge-red' : 'badge-amber'}`}>{statuses[item.status] || item.status}</span>{item.status !== 'confirmed' && item.detail ? <span className="audit-detail">{item.detail}</span> : null}</td></tr>)}</tbody></table></div> : audit.data ? <Empty title="Sem alterações" icon={History}/> : null}</details>
    {data?.otherRulesCount ? <details className="advanced-rules"><summary>{number(data.otherRulesCount)} regras avançadas</summary><p>Gerencie essas regras na interface do resolvedor DNS.</p></details> : null}
  </>;
}
