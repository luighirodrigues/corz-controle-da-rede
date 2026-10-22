import { useState } from 'react';
import { Plus } from 'lucide-react';
import { dateTime, number, queryString } from '../api';
import { useDebounced, useResource } from '../hooks';
import { Empty, ErrorBox, Filters, Loading, Pagination, SearchField } from '../components';

export default function Domains({ filters, onFilters, clients, revision, admin, onBlock, blocked, onManual, showFilters = true }) {
  const [search, setSearch] = useState('');
  const [pageState, setPageState] = useState({ key: '', page: 1 });
  const debounced = useDebounced(search);
  const filterKey = queryString({ ...filters, search: debounced });
  const page = pageState.key === filterKey ? pageState.page : 1;
  const resource = useResource(`/domains${queryString({ ...filters, search: debounced, page, pageSize: 20 })}`, revision);
  const data = resource.data;
  return <>
    {showFilters ? <Filters filters={filters} clients={clients} onChange={onFilters}/> : null}
    <section className="panel ranking-list"><div className="list-toolbar"><SearchField value={search} onChange={setSearch}/>{admin ? <button className="button button-primary" onClick={onManual}><Plus size={17}/>Bloquear domínio</button> : null}</div>
      <ErrorBox error={resource.error} onRetry={resource.retry}/>
      {!data && resource.loading ? <Loading/> : data ? <div aria-busy={resource.loading}>
        {data.items.length ? <div className="table-scroll"><table className="data-table concise-ranking"><thead><tr><th>Domínio</th><th className="align-right">Consultas</th>{admin ? <th className="align-right"><span className="sr-only">Ação</span></th> : null}</tr></thead><tbody>{data.items.map((row, index) => <tr key={row.domain}><td><span className="domain-cell"><span className="rank-number">{(page - 1) * 20 + index + 1}</span><strong className="domain-text" title={`Última consulta: ${dateTime(row.lastSeen)}`}>{row.domain}</strong></span></td><td className="align-right numeric">{number(row.queries)}</td>{admin ? <td className="align-right">{row.isBlocked || blocked.has(row.domain) ? <span className="badge badge-red">Bloqueado</span> : <button className="table-action table-action-danger" title="Bloquear domínio e subdomínios" onClick={() => onBlock({ domain: row.domain, action: 'block' })}>Bloquear</button>}</td> : null}</tr>)}</tbody></table></div> : <Empty title="Nenhum domínio encontrado">{search ? 'Tente outra busca.' : 'Ajuste os filtros ou verifique o DNS dos dispositivos.'}</Empty>}
        <Pagination page={data.page ?? page} total={data.total ?? 0} pageSize={data.pageSize ?? 20} onChange={(next) => setPageState({ key: filterKey, page: next })}/>
      </div> : null}
    </section>
  </>;
}
