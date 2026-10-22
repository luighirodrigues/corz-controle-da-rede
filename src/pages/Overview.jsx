import { Activity, ShieldBan, Globe, Monitor, ArrowUpRight, ArrowRight } from 'lucide-react';
import { useResource } from '../hooks';
import { number, queryString } from '../api';
import { Empty, ErrorBox, Filters, Loading } from '../components';
import Chart from '../Chart';

const metrics = [
  { key: 'queries', label: 'Consultas DNS', icon: Activity, className: 'blue' },
  { key: 'blocked', label: 'Consultas bloqueadas', icon: ShieldBan, className: 'red' },
  { key: 'domains', label: 'Domínios distintos', icon: Globe, className: 'violet' },
  { key: 'clients', label: 'Dispositivos no período', icon: Monitor, className: 'teal' },
];

function Ranking({ rows, total, admin, onBlock, blocked }) {
  return <div className="table-scroll"><table className="data-table ranking-table"><thead><tr><th>Domínio</th><th className="align-right">Consultas</th><th>Participação</th>{admin ? <th><span className="sr-only">Ação</span></th> : null}</tr></thead><tbody>{rows.slice(0, 8).map((row, index) => <tr key={row.domain}><td><div className="domain-cell"><span className="rank-number">{index + 1}</span><span className="domain-text">{row.domain}</span></div></td><td className="align-right numeric">{number(row.queries)}</td><td><div className="share-cell"><div className="share-track"><div style={{ width: `${Math.min(100, total ? row.queries / total * 100 : 0)}%` }}/></div><span>{total ? (row.queries / total * 100).toLocaleString('pt-BR', { maximumFractionDigits: 1 }) : 0}%</span></div></td>{admin ? <td className="align-right">{blocked.has(row.domain) ? <span className="badge badge-red">Bloqueado</span> : <button className="table-action table-action-danger" onClick={() => onBlock({ domain: row.domain, action: 'block' })}>Bloquear</button>}</td> : null}</tr>)}</tbody></table></div>;
}

export default function Overview({ filters, onFilters, clients, revision, admin, onBlock, blocked, navigate }) {
  const resource = useResource(`/overview${queryString(filters)}`, revision);
  const data = resource.data;
  const blockedPercent = data?.totals.queries ? data.totals.blocked / data.totals.queries * 100 : 0;
  return <>
    <Filters filters={filters} onChange={onFilters} clients={clients}/>
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {!data && resource.loading ? <Loading/> : data ? <div aria-busy={resource.loading}>
      <div className="metrics">{metrics.map(({ key, label, icon: Icon, className }) => <section className="metric" key={key}><div className="metric-top"><span>{label}</span><span className={`metric-icon ${className}`}><Icon size={19}/></span></div><strong className="metric-value">{number(data.totals[key])}</strong><span className="metric-caption">{key === 'blocked' ? `${blockedPercent.toLocaleString('pt-BR', { maximumFractionDigits: 1 })}% das consultas no período` : key === 'queries' ? 'Solicitações feitas ao DNS' : key === 'domains' ? 'Agrupados pelo domínio principal' : 'Com consultas registradas'}</span></section>)}</div>
      <section className="panel chart-panel"><div className="panel-heading"><div><h2>Atividade da rede</h2><p>Consultas DNS ao longo do período selecionado</p></div><div className="chart-legend"><span><i/>Consultas</span><span><i/>Bloqueadas</span></div></div><Chart series={data.series}/></section>
      <div className="dashboard-columns"><section className="panel domains-panel"><div className="panel-heading"><div><h2>Domínios mais consultados</h2><p>Subdomínios reunidos no domínio principal</p></div><button className="text-button" onClick={() => navigate('domains')}>Ver todos<ArrowUpRight size={16}/></button></div>{data.topDomains.length ? <Ranking rows={data.topDomains} total={data.totals.queries} admin={admin} onBlock={onBlock} blocked={blocked}/> : <Empty>Nenhum domínio no período. Confira se os dispositivos estão usando este AdGuard como DNS.</Empty>}</section>
      <section className="panel most-blocked-panel"><div className="panel-heading"><div><h2>Mais bloqueados</h2><p>Consultas impedidas pelos filtros</p></div><ShieldBan size={19} className="muted"/></div>{data.topBlocked.length ? <div className="blocked-ranking">{data.topBlocked.slice(0, 6).map((row) => <div className="blocked-ranking-row" key={row.domain}><span className="blocked-domain-icon"><Globe size={17}/></span><div><strong>{row.domain}</strong><span>{number(row.blocked)} consultas bloqueadas</span></div></div>)}</div> : <Empty title="Nenhuma consulta bloqueada" icon={ShieldBan}>Os domínios bloqueados mais consultados aparecerão aqui.</Empty>}<button className="panel-footer-link" onClick={() => navigate('blocks')}>Gerenciar bloqueios<ArrowRight size={16}/></button></section></div>
      <p className="data-note">As contagens representam consultas DNS, não visitas a páginas. Aplicativos e tarefas em segundo plano também fazem consultas.</p>
    </div> : null}
  </>;
}
