import { useEffect, useId, useState } from 'react';
import { Globe } from 'lucide-react';
import { dateTime, number, queryString } from '../api';
import { useDebounced, useResource } from '../hooks';
import { Empty, ErrorBox, Filters, Loading } from '../components';

const periodOf = (filters) => ({ range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}) });

function SiteResult({ filters, revision, admin, onBlock, blocked }) {
  const resource = useResource(`/site-clients${queryString({ domain: filters.site, ...periodOf(filters) })}`, revision);
  const data = resource.data;
  const isBlocked = data?.isBlocked || blocked.has(filters.site);
  return <section className="panel site-result">
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {!data && resource.loading ? <Loading/> : data ? <div aria-busy={resource.loading}>
      <div className="site-summary"><div><strong className="site-summary-domain">{data.domain}</strong><span>{number(data.totals.queries)} {data.totals.queries === 1 ? 'consulta' : 'consultas'} · {number(data.totals.clients)} {data.totals.clients === 1 ? 'dispositivo' : 'dispositivos'}</span></div>
        {isBlocked ? <span className="badge badge-red">Bloqueado</span> : admin ? <button className="button button-danger" onClick={() => onBlock({ domain: data.domain, action: 'block' })}>Bloquear site</button> : null}</div>
      {data.items.length ? <div className="table-scroll"><table className="data-table site-table"><thead><tr><th>Dispositivo</th><th className="align-right">Consultas</th><th className="align-right">Bloqueadas</th><th className="align-right">Último acesso</th></tr></thead><tbody>{data.items.map((row) => <tr key={row.id}>
        <td><span className="site-device"><strong>{row.name}</strong>{row.name !== row.id ? <span>{row.id}</span> : null}</span></td>
        <td className="align-right numeric">{number(row.queries)}</td>
        <td className="align-right numeric">{number(row.blocked)}</td>
        <td className="align-right date-cell">{dateTime(row.lastSeen)}</td>
      </tr>)}</tbody></table></div> : <Empty icon={Globe} title="Nenhum dispositivo consultou este site">Confira o nome (por exemplo, youtube.com) ou amplie o período.</Empty>}
    </div> : null}
  </section>;
}

export default function Sites({ filters, onFilters, revision, admin, onBlock, blocked }) {
  const listId = useId();
  const [text, setText] = useState(filters.site);
  useEffect(() => setText(filters.site), [filters.site]);
  const debounced = useDebounced(text.trim().toLowerCase());
  const suggestions = useResource(`/domains${queryString({ ...periodOf(filters), search: debounced, page: 1, pageSize: 20 })}`, revision);
  const commit = (value = text) => {
    const site = value.trim().toLowerCase();
    if (site !== filters.site) onFilters({ ...filters, site });
  };
  const change = (value) => {
    setText(value);
    if ((suggestions.data?.items ?? []).some((row) => row.domain === value.trim().toLowerCase())) commit(value);
  };
  return <>
    <p className="client-intro">Veja quais dispositivos consultaram um site, quantas vezes e quando foi o último acesso.</p>
    <Filters filters={filters} onChange={onFilters} showClient={false}>
      <form className="filter-control filter-site" onSubmit={(event) => { event.preventDefault(); commit(); }}>
        <label htmlFor={`${listId}-site`}>Site</label>
        <input id={`${listId}-site`} list={listId} value={text} onChange={(event) => change(event.target.value)} onBlur={() => commit()} placeholder="Digite ou escolha um site" maxLength={253} autoComplete="off" autoCapitalize="none" spellCheck="false"/>
        <datalist id={listId}>{(suggestions.data?.items ?? []).map((row) => <option key={row.domain} value={row.domain}/>)}</datalist>
      </form>
    </Filters>
    <p className="client-data-note">Contagens são consultas DNS, não visitas a páginas.</p>
    {filters.site ? <SiteResult filters={filters} revision={revision} admin={admin} onBlock={onBlock} blocked={blocked}/> : <section className="panel"><Empty icon={Globe} title="Selecione um site">Escolha um site no campo para ver os dispositivos que o consultaram no período.</Empty></section>}
  </>;
}
