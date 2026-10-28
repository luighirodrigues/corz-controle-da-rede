import { Activity, ShieldBan } from 'lucide-react';
import { useResource } from '../hooks';
import { dateTime, number, queryString } from '../api';
import { Empty, ErrorBox, Filters, Loading } from '../components';

export default function Dashboard({ filters, onFilters, revision, blocked }) {
  const period = { range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}) };
  const resource = useResource(`/overview${queryString(period)}`, revision);
  const items = resource.data?.topDomains ?? [];
  return <>
    <Filters filters={filters} onChange={onFilters} showClient={false}/>
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {!resource.data && resource.loading ? <Loading/> : resource.data ? items.length ? <ol className="site-cards" aria-busy={resource.loading} aria-label="Sites mais acessados">
      {items.map((row, index) => <li key={row.domain}><a className="site-card" href={`#site${queryString({ domain: row.domain, ...period })}`}>
        <span className="site-card-top"><span className="site-card-rank">{index + 1}</span>{blocked.has(row.domain) ? <span className="badge badge-red"><ShieldBan size={12}/>Bloqueado</span> : null}</span>
        <strong className="site-card-domain">{row.domain}</strong>
        <span className="site-card-count numeric"><Activity size={14}/>{number(row.queries)} {row.queries === 1 ? 'consulta' : 'consultas'}</span>
        <span className="site-card-meta">{row.blocked ? `${number(row.blocked)} bloqueadas · ` : ''}Último acesso {dateTime(row.lastSeen)}</span>
      </a></li>)}
    </ol> : <section className="panel"><Empty title="Nenhum site consultado">Ajuste o período ou verifique o DNS dos dispositivos.</Empty></section> : null}
  </>;
}
