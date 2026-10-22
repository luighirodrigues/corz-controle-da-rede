import { useState } from 'react';
import { Ban, Globe, Plus } from 'lucide-react';
import { dateTime, number, queryString } from '../api';
import { useDebounced, useResource } from '../hooks';
import { Empty, ErrorBox, Filters, Loading, Pagination, SearchField } from '../components';

export default function Domains({ filters, onFilters, clients, revision, admin, onBlock, blocked, onManual }) {
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const debounced = useDebounced(search);
  const resource = useResource(`/domains${queryString({ ...filters, search: debounced, page, pageSize: 20 })}`, revision);
  const data = resource.data;
  return <>
    <Filters filters={filters} clients={clients} onChange={(next) => { setPage(1); onFilters(next); }}/>
    <section className="panel"><div className="list-toolbar"><SearchField value={search} onChange={(value) => { setSearch(value); setPage(1); }}/><div className="toolbar-right"><span className="count-label">{data ? `${number(data.total)} domínios` : ''}</span>{admin ? <button className="button button-primary" onClick={onManual}><Plus size={17}/>Bloquear domínio</button> : null}</div></div>
      <ErrorBox error={resource.error} onRetry={resource.retry}/>
      {!data && resource.loading ? <Loading/> : data ? <div aria-busy={resource.loading}>
        {data.items.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Domínio principal</th><th className="align-right">Consultas</th><th className="align-right">Bloqueadas</th><th>Última consulta</th><th>Regra manual</th>{admin ? <th className="align-right">Ação</th> : null}</tr></thead><tbody>{data.items.map((row) => <tr key={row.domain}><td><span className="domain-cell"><Globe size={17} className="muted"/><strong className="domain-text">{row.domain}</strong></span></td><td className="align-right numeric">{number(row.queries)}</td><td className="align-right numeric">{number(row.blocked)}</td><td className="date-cell">{dateTime(row.lastSeen)}</td><td>{row.isBlocked || blocked.has(row.domain) ? <span className="badge badge-red">Bloqueado</span> : <span className="badge badge-neutral">Sem bloqueio manual</span>}</td>{admin ? <td className="align-right"><button className="table-action table-action-danger" disabled={row.isBlocked || blocked.has(row.domain)} onClick={() => onBlock({ domain: row.domain, action: 'block' })}><Ban size={14}/>Bloquear</button></td> : null}</tr>)}</tbody></table></div> : <Empty>{search ? 'Nenhum resultado para essa busca. Experimente outro domínio.' : 'Confira o período selecionado e se os dispositivos usam este AdGuard como DNS.'}</Empty>}
        <Pagination page={data.page} total={data.total} pageSize={data.pageSize} onChange={setPage}/>
      </div> : null}
    </section>
    <p className="data-note">O bloqueio manual vale para o domínio e todos os subdomínios. As consultas bloqueadas também podem vir de outras listas do AdGuard.</p>
  </>;
}
