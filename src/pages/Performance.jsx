import { Gauge, Database, Timer, Zap } from 'lucide-react';
import { useResource } from '../hooks';
import { dateTime, number, queryString } from '../api';
import { Empty, ErrorBox, Filters, Loading } from '../components';
import Chart from '../Chart';

const ms = (value) => value === null || value === undefined ? '—' : `${value.toLocaleString('pt-BR', { maximumFractionDigits: 1 })} ms`;
const latencyLines = [{ key: 'avgMs', label: 'Tempo médio', color: 'var(--viz-1)', width: 2.5 }];

export default function Performance({ filters, onFilters, clients, revision }) {
  const query = { range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}), client: filters.client };
  const resource = useResource(`/latency${queryString(query)}`, revision);
  const data = resource.data;
  const summary = data?.summary;
  const metrics = summary ? [
    { label: 'Média sem cache', value: ms(summary.avgMs), icon: Timer },
    { label: 'p95 (95% respondem em até)', value: ms(summary.p95Ms), icon: Gauge },
    { label: 'Respostas do cache', value: summary.cachedPct === null ? '—' : `${summary.cachedPct.toLocaleString('pt-BR')}%`, icon: Database },
    { label: 'Média geral', value: ms(summary.avgAllMs), icon: Zap },
  ] : [];
  return <>
    <Filters filters={filters} onChange={onFilters} clients={clients}/>
    <ErrorBox error={resource.error} onRetry={resource.retry}/>
    {!data && resource.loading ? <Loading/> : data ? <div aria-busy={resource.loading}>
      {summary.upstreamQueries === 0 && summary.cachedPct === null ? <section className="panel"><Empty title="Sem medições de tempo neste período" icon={Gauge}>{data.availableFrom ? `Latência disponível desde ${dateTime(data.availableFrom)}.` : 'As medições começam a ser guardadas a partir da próxima atualização.'}</Empty></section> : <>
        <div className="metrics metrics-compact metrics-four">{metrics.map(({ label, value, icon: Icon }) => <section className="metric" key={label}><span className="metric-icon"><Icon size={18}/></span><div><span className="metric-label">{label}</span><strong className="metric-value">{value}</strong></div></section>)}</div>
        <section className="panel chart-panel"><div className="panel-heading"><div><h2>Tempo médio de resposta (ms)</h2><p>Só respostas que foram ao servidor DNS, sem cache e sem bloqueios.{data.availableFrom ? ` Latência disponível desde ${dateTime(data.availableFrom)}.` : ''}</p></div></div>
          <Chart series={data.series} lines={latencyLines} title="Tempo médio de resposta do DNS ao longo do período" format={(value) => value.toLocaleString('pt-BR', { maximumFractionDigits: 1 })} unit=" ms" description={`Média de ${ms(summary.avgMs)} em ${number(summary.upstreamQueries)} respostas sem cache.`}/></section>
        <div className="performance-tables">
          <section className="panel"><h2>Servidor DNS</h2><p>Média por servidor de destino.</p>{data.upstreams.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Servidor DNS</th><th className="align-right">Média</th><th className="align-right">Respostas</th></tr></thead><tbody>{data.upstreams.map((row) => <tr key={row.upstream}><td>{row.upstream}</td><td className="align-right numeric">{ms(row.avgMs)}</td><td className="align-right numeric">{number(row.queries)}</td></tr>)}</tbody></table></div> : <Empty title="Sem respostas de servidor" icon={Gauge}/>}</section>
          <section className="panel"><h2>Sites mais lentos de resolver</h2><p>Mínimo de 20 consultas sem cache.</p>{data.slowDomains.length ? <div className="table-scroll"><table className="data-table"><thead><tr><th>Site</th><th className="align-right">Média</th><th className="align-right">Consultas</th></tr></thead><tbody>{data.slowDomains.map((row) => <tr key={row.domain}><td><a href={`#site${queryString({ domain: row.domain, range: filters.range, ...(filters.range === 'custom' ? { from: filters.from, to: filters.to } : {}) })}`}>{row.domain}</a></td><td className="align-right numeric">{ms(row.avgMs)}</td><td className="align-right numeric">{number(row.queries)}</td></tr>)}</tbody></table></div> : <Empty title="Nenhum site com consultas suficientes" icon={Gauge}/>}</section>
        </div>
      </>}
      <p className="performance-note">É o tempo que o resolvedor DNS leva para resolver o nome do site. Não é o tempo de carregar a página nem a latência do link. Respostas do cache saem em menos de 1 ms.</p>
    </div> : null}
  </>;
}
