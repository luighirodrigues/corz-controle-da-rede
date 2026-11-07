import { Activity, ShieldBan, Globe, Monitor } from 'lucide-react';
import { useResource } from '../hooks';
import { number, queryString } from '../api';
import { Empty, ErrorBox, Filters } from '../components';
import Chart from '../Chart';
import Domains from './Domains';

const metrics = [
  { key: 'queries', label: 'Consultas DNS', icon: Activity, className: 'blue' },
  { key: 'blocked', label: 'Bloqueadas', icon: ShieldBan, className: 'red' },
  { key: 'domains', label: 'Domínios', icon: Globe, className: 'violet' },
  { key: 'clients', label: 'Dispositivos', icon: Monitor, className: 'teal' },
];

export default function Overview(props) {
  const { filters, onFilters, clients, revision } = props;
  const resource = useResource(`/overview${queryString(filters)}`, revision);
  const data = resource.data;
  return <>
    {props.showFilters !== false ? <Filters filters={filters} onChange={onFilters} clients={clients}/> : null}
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {data && props.showMetrics !== false ? <div className="metrics metrics-compact">{metrics.map(({ key, label, icon: Icon, className }) => <section className="metric" key={key}><span className={`metric-icon ${className}`}><Icon size={18}/></span><div><span className="metric-label">{label}</span><strong className="metric-value">{number(data.totals[key])}</strong></div></section>)}</div> : null}
    <Domains {...props} showFilters={false}/>
    {data ? <details className="panel disclosure activity-details"><summary><Activity size={17}/>Atividade</summary><div className="activity-content"><div><div className="chart-legend"><span><i/>Consultas</span><span><i/>Bloqueadas</span></div><Chart series={data.series}/></div><div className="activity-blocked"><h2>Mais bloqueados</h2>{data.topBlocked.length ? <div className="blocked-ranking">{data.topBlocked.slice(0, 6).map((row) => <div className="blocked-ranking-row" key={row.domain}><span className="blocked-domain-icon"><Globe size={17}/></span><div><strong>{row.domain}</strong><span>{number(row.blocked)} consultas</span></div></div>)}</div> : <Empty title="Sem consultas bloqueadas" icon={ShieldBan}/>}</div></div></details> : null}
  </>;
}
