import { useState } from 'react';
import { Activity, CalendarDays, Clock, Monitor, ShieldBan } from 'lucide-react';
import { duration, number, queryString } from '../api';
import { useResource } from '../hooks';
import { Card, Empty, ErrorBox, Filters, Loading, hoursValid } from '../components';
import AliasDialog from '../AliasDialog';
import DevicePicker, { Avatar, Presence, sortByRecent } from '../DevicePicker';
import DayStrip, { dayNames } from '../DayStrip';
import Donut from '../charts/Donut';
import Heatmap from '../charts/Heatmap';
import BarList from '../charts/BarList';
import Timeline from '../charts/Timeline';
import Overview from './Overview';

const pad = (hour) => String(hour).padStart(2, '0');

function RecentUsers({ clients, reference, onPick }) {
  const recent = sortByRecent(clients).filter((client) => client.lastSeen).slice(0, 10);
  if (!recent.length) return <section className="panel"><Empty icon={Monitor} title="Escolha um usuário">Use a lista acima para ver o que a pessoa anda fazendo e em quais horários.</Empty></section>;
  return <section className="recent-users" aria-labelledby="recent-users-title">
    <h2 id="recent-users-title">Ativos recentemente</h2>
    <ol className="site-cards">
      {recent.map((client) => <li key={client.id}><button type="button" className="site-card" onClick={() => onPick(client.id)}>
        <Avatar client={client}/>
        <strong className="site-card-domain">{client.name}</strong>
        <span className="site-card-meta">{client.name !== client.id ? client.id : ' '}</span>
        <Presence client={client} reference={reference}/>
      </button></li>)}
    </ol>
  </section>;
}

const metrics = [
  { key: 'queries', label: 'Consultas DNS', icon: Activity, className: 'blue' },
  { key: 'blocked', label: 'Bloqueadas', icon: ShieldBan, className: 'red' },
  { key: 'time', label: 'Tempo ativo (estimado)', icon: Clock, className: 'violet' },
  { key: 'days', label: 'Dias com uso', icon: CalendarDays, className: 'teal' },
];

export default function Clients(props) {
  const { filters, onFilters, clients, clientsLoading, revision, syncedAt, admin, onChanged, notify } = props;
  const [showHidden, setShowHidden] = useState(false);
  const [renaming, setRenaming] = useState(null);
  const client = filters.client;
  const selected = clients.find((item) => item.id === client);
  const reference = syncedAt ? Date.parse(syncedAt) : Date.now();
  const period = { range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}) };
  const hours = hoursValid(filters) ? { hourFrom: filters.hourFrom, hourTo: filters.hourTo } : {};
  const hidden = showHidden ? { showHidden: 1 } : {};
  const base = { client, ...period, ...hours, ...hidden };

  const activity = useResource(client ? `/client-activity${queryString(base)}` : null, revision);
  const insights = useResource(client ? `/insights${queryString(base)}` : null, revision);
  const days = activity.data?.days ?? [];
  const selectedDay = days.some((day) => day.date === filters.day) ? filters.day : [...days].reverse().find((day) => day.activeMinutes > 0)?.date ?? null;
  const dayResource = useResource(client && selectedDay ? `/client-day${queryString({ client, date: selectedDay, ...hidden })}` : null, revision);

  const summary = activity.data?.summary;
  const data = insights.data;
  const window = data?.window ?? null;
  const when = window ? ` das ${window.from} às ${window.to}` : '';
  const pickClient = (id) => onFilters({ ...filters, client: id, day: '' });
  const selectHour = (hour) => onFilters({ ...filters, hourFrom: `${pad(hour)}:00`, hourTo: `${pad((hour + 1) % 24)}:00` });
  // Domains table and "Atividade" reuse Overview; send it only valid filters.
  const tableFilters = { ...filters, day: '', ...(hours.hourFrom ? {} : { hourFrom: '', hourTo: '' }) };
  const dayTitle = selectedDay ? (() => { const names = dayNames(selectedDay); return `Linha do tempo de ${names.short}, ${names.label}`; })() : 'Linha do tempo';
  const timelineResource = selectedDay ? dayResource : activity;
  const timelineEmpty = !selectedDay && activity.data ? 'Sem consultas neste período.' : dayResource.data && dayResource.data.general.length === 0 ? 'Sem consultas neste dia.' : null;

  return <>
    <p className="client-intro">Veja o que cada pessoa anda fazendo e em quais horários, pelo nome ou IP do dispositivo na rede.</p>
    <DevicePicker clients={clients} value={client} onChange={pickClient} reference={reference} loading={clientsLoading} onRename={admin ? () => setRenaming(selected) : undefined}/>
    {renaming ? <AliasDialog client={renaming} onClose={() => setRenaming(null)} onSaved={(result) => { setRenaming(null); onChanged?.(); notify?.(result.alias ? 'Nome salvo.' : 'Nome removido.'); }}/> : null}
    <p className="client-data-note">Os registros mostram consultas DNS, não visitas a páginas, e incluem aplicativos em segundo plano. Tempos são estimados.</p>
    {client ? <>
      <Filters filters={filters} onChange={onFilters} showClient={false} showHours/>
      <ErrorBox error={activity.error} onRetry={activity.retry}/>
      {summary ? <div className="metrics metrics-compact" aria-busy={activity.loading}>{metrics.map(({ key, label, icon: Icon, className }) => <section className="metric" key={key}><span className={`metric-icon ${className}`}><Icon size={18}/></span><div><span className="metric-label">{label}</span><strong className="metric-value">{key === 'time' ? duration(summary.activeMinutes) : key === 'days' ? `${summary.activeDays} de ${summary.totalDays}` : number(summary[key])}</strong></div></section>)}</div> : activity.loading ? <Loading/> : null}

      <section className="insight-card insight-card-wide day-card" aria-labelledby="day-card-title">
        <div className="insight-heading"><div><h2 id="day-card-title">Dias</h2><p>Escolha um dia para ver a linha do tempo. A barra mostra o tempo ativo, em relação a 12 horas.</p></div></div>
        {activity.data ? <DayStrip days={days} selected={selectedDay} onSelect={(day) => onFilters({ ...filters, day })}/> : <Loading/>}
      </section>

      <Card wide title={dayTitle} subtitle="Cada bloco é um trecho de uso contínuo; pausas de até 10 minutos contam como o mesmo trecho. Passe o mouse ou foque um bloco para ver o horário e os sites." resource={timelineResource} empty={timelineEmpty}>
        {dayResource.data && selectedDay ? <>
          <Timeline data={dayResource.data} window={window}/>
          <p className="insight-note"><span>O tempo ativo conta intervalos de 5 minutos com consultas; pausas de até 10 minutos contam como a mesma sessão. Aplicativos em segundo plano também consultam.</span></p>
        </> : null}
      </Card>

      <div className="insight-grid">
        <Card title="Sites" subtitle={`Top 5 em consultas DNS${when}. Não são visitas.`} resource={insights} empty={data && data.sites.total === 0 ? 'Sem consultas neste período.' : null}>
          {data ? <>
            <Donut title="Sites mais consultados" items={data.sites.items.map((item) => ({ key: item.domain, label: item.domain, value: item.queries }))} others={data.sites.others} total={data.sites.total}/>
            {data.sites.hidden.queries > 0 || showHidden ? <p className="insight-note">
              {showHidden ? <span>Mostrando todos os domínios, inclusive os ocultos.</span> : <span>{number(data.sites.hidden.queries)} {data.sites.hidden.queries === 1 ? 'consulta de sistema oculta' : 'consultas de sistema ocultas'}</span>}
              <button type="button" className="text-button" onClick={() => setShowHidden(!showHidden)}>{showHidden ? 'Ocultar de novo' : 'Mostrar tudo'}</button>
            </p> : null}
          </> : null}
        </Card>
        <Card title="Aplicativos" subtitle={`Serviços conhecidos do resolvedor DNS${when}.`} resource={insights} empty={data && data.apps.identified === 0 ? 'Nenhum aplicativo conhecido foi identificado neste período.' : null}>
          {data ? <>
            <Donut title="Aplicativos mais usados" items={data.apps.items.map((item) => ({ key: item.id, label: item.name, value: item.queries, icon: item.icon }))} others={data.apps.others} total={data.apps.identified}/>
            <p className="insight-note"><span>{data.apps.identifiedPct.toLocaleString('pt-BR')}% das consultas foram identificadas como aplicativos.</span></p>
          </> : null}
        </Card>
      </div>

      <Card wide title="Uso por dia da semana e hora" subtitle="Mostra o dia inteiro, sem o filtro de horário. Clique numa hora para filtrar por ela." resource={insights} empty={data && data.heatmap.length === 0 ? 'Sem consultas neste período.' : null}>
        {data ? <Heatmap cells={data.heatmap} window={window} onSelect={selectHour}/> : null}
      </Card>

      <Card wide title="Tempo estimado por site" subtitle={`Top 8 por tempo ativo${when}. Intervalos de 5 minutos com consultas.`} resource={activity} empty={summary && activity.data.sites.length === 0 ? 'Sem consultas neste período.' : null}>
        {summary ? <BarList label="Tempo estimado por site" unit="ativo" format={duration} items={activity.data.sites.map((site) => ({ key: site.domain, label: site.domain, value: site.activeMinutes }))}/> : null}
      </Card>

      <Overview {...props} filters={tableFilters} onFilters={onFilters} showFilters={false} showMetrics={false}/>
    </> : clientsLoading && !clients.length ? <section className="panel"><Loading label="Carregando dispositivos…"/></section>
      : clients.length ? <RecentUsers clients={clients} reference={reference} onPick={pickClient}/>
        : <section className="panel"><Empty icon={Monitor} title="Nenhum dispositivo encontrado">Os dispositivos aparecerão aqui quando forem identificados pelo resolvedor DNS.</Empty></section>}
  </>;
}
