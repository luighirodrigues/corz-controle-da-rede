import { useState } from 'react';
import { Activity, EyeOff, ShieldBan } from 'lucide-react';
import { useResource } from '../hooks';
import { dateTime, number, queryString } from '../api';
import { Empty, ErrorBox, Filters, Loading, hoursValid } from '../components';
import Donut from '../charts/Donut';
import Heatmap from '../charts/Heatmap';
import BarList from '../charts/BarList';
import HiddenDomains from './HiddenDomains';

const pad = (hour) => String(hour).padStart(2, '0');

function Card({ title, subtitle, action, resource, empty, wide = false, children }) {
  return <section className={`insight-card ${wide ? 'insight-card-wide' : ''}`} aria-busy={resource.loading}>
    <div className="insight-heading"><div><h2>{title}</h2>{subtitle ? <p>{subtitle}</p> : null}</div>{action}</div>
    {resource.error ? <ErrorBox error={resource.error} onRetry={resource.retry}/> : !resource.data ? <Loading/> : empty ? <div className="insight-empty">{empty}</div> : children}
  </section>;
}

export default function Dashboard({ filters, onFilters, revision, blocked, admin }) {
  const [showHidden, setShowHidden] = useState(false);
  const [hiddenOpen, setHiddenOpen] = useState(false);
  const [hiddenRevision, setHiddenRevision] = useState(0);
  const period = { range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}) };
  const hours = hoursValid(filters) ? { hourFrom: filters.hourFrom, hourTo: filters.hourTo } : {};
  const overview = useResource(`/overview${queryString({ ...period, ...hours })}`, revision);
  const insights = useResource(`/insights${queryString({ ...period, ...hours, ...(showHidden ? { showHidden: 1 } : {}) })}`, revision + hiddenRevision);
  const hiddenList = useResource('/hidden-domains', hiddenRevision);
  const items = overview.data?.topDomains ?? [];
  const data = insights.data;
  const window = data?.window ?? null;
  const when = window ? ` das ${window.from} às ${window.to}` : '';
  const selectHour = (hour) => onFilters({ ...filters, hourFrom: `${pad(hour)}:00`, hourTo: `${pad((hour + 1) % 24)}:00` });
  const hiddenCount = hiddenList.data?.items.length;
  const hiddenAction = <button type="button" className="text-button" onClick={() => setHiddenOpen(true)}><EyeOff size={14}/>Domínios ocultos{hiddenCount !== undefined ? ` (${hiddenCount})` : ''}</button>;
  return <>
    <Filters filters={filters} onChange={onFilters} showClient={false} showHours/>
    <ErrorBox error={overview.error} onRetry={overview.retry}/>
    {!overview.data && overview.loading ? <Loading/> : overview.data ? items.length ? <ol className="site-cards" aria-busy={overview.loading} aria-label="Sites mais acessados">
      {items.map((row, index) => <li key={row.domain}><a className="site-card" href={`#site${queryString({ domain: row.domain, ...period })}`}>
        <span className="site-card-top"><span className="site-card-rank">{index + 1}</span>{blocked.has(row.domain) ? <span className="badge badge-red"><ShieldBan size={12}/>Bloqueado</span> : null}</span>
        <strong className="site-card-domain">{row.domain}</strong>
        <span className="site-card-count numeric"><Activity size={14}/>{number(row.queries)} {row.queries === 1 ? 'consulta' : 'consultas'}</span>
        <span className="site-card-meta">{row.blocked ? `${number(row.blocked)} bloqueadas · ` : ''}Último acesso {dateTime(row.lastSeen)}</span>
      </a></li>)}
    </ol> : <section className="panel"><Empty title="Nenhum site consultado">Ajuste o período ou verifique o DNS dos dispositivos.</Empty></section> : null}

    <div className="insight-grid">
      <Card title="Sites" subtitle={`Top 5 em consultas DNS${when}. Não são visitas.`} action={hiddenAction} resource={insights} empty={data && data.sites.total === 0 ? 'Sem consultas neste período.' : null}>
        {data ? <>
          <Donut title="Sites mais consultados" items={data.sites.items.map((item) => ({ key: item.domain, label: item.domain, value: item.queries }))} others={data.sites.others} total={data.sites.total}/>
          {data.sites.hidden.queries > 0 || showHidden ? <p className="insight-note">
            {showHidden ? <span>Mostrando todos os domínios, inclusive os ocultos.</span> : <span>{number(data.sites.hidden.queries)} {data.sites.hidden.queries === 1 ? 'consulta de sistema oculta' : 'consultas de sistema ocultas'}</span>}
            <button type="button" className="text-button" onClick={() => setShowHidden(!showHidden)}>{showHidden ? 'Ocultar de novo' : 'Mostrar tudo'}</button>
          </p> : null}
        </> : null}
      </Card>
      <Card title="Aplicativos" subtitle={`Serviços conhecidos do AdGuard${when}.`} resource={insights} empty={data && data.apps.identified === 0 ? 'Nenhum aplicativo conhecido foi identificado neste período.' : null}>
        {data ? <>
          <Donut title="Aplicativos mais usados" items={data.apps.items.map((item) => ({ key: item.id, label: item.name, value: item.queries, icon: item.icon }))} others={data.apps.others} total={data.apps.identified}/>
          <p className="insight-note"><span>{data.apps.identifiedPct.toLocaleString('pt-BR')}% das consultas foram identificadas como aplicativos.</span></p>
        </> : null}
      </Card>
    </div>

    <Card wide title="Uso por dia da semana e hora" subtitle="Mostra o dia inteiro, sem o filtro de horário. Clique numa hora para filtrar por ela." resource={insights} empty={data && data.heatmap.length === 0 ? 'Sem consultas neste período.' : null}>
      {data ? <Heatmap cells={data.heatmap} window={window} onSelect={selectHour}/> : null}
    </Card>

    <Card wide title="Dispositivos que mais consultam" subtitle={`Top 10 em consultas DNS${when}.`} resource={insights} empty={data && data.devices.length === 0 ? 'Sem consultas neste período.' : null}>
      {data ? <BarList label="Dispositivos que mais consultam" items={data.devices.map((device) => ({ key: device.id, label: device.name, detail: device.name !== device.id ? device.id : null, value: device.queries, href: `#clients${queryString({ client: device.id })}` }))}/> : null}
    </Card>

    {hiddenOpen ? <HiddenDomains admin={admin} onClose={() => setHiddenOpen(false)} onSaved={() => { setHiddenOpen(false); setHiddenRevision((value) => value + 1); }}/> : null}
  </>;
}
