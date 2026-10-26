import { useId } from 'react';
import { number } from './api';

export default function Chart({ series = [] }) {
  const id = useId();
  const width = 900, height = 210, left = 46, right = 12, top = 18, bottom = 30;
  const maximum = Math.max(4, ...series.map((point) => point.queries || 0));
  const ceiling = Math.ceil(maximum / 4) * 4;
  const x = (index) => left + index * (width - left - right) / Math.max(1, series.length - 1);
  const y = (value) => top + (height - top - bottom) * (1 - value / ceiling);
  const points = (key) => series.map((point, index) => `${x(index)},${y(point[key] || 0)}`).join(' ');
  const area = series.length ? `${left},${y(0)} ${points('queries')} ${x(series.length - 1)},${y(0)}` : '';
  const ticks = series.length ? [...new Set([0, Math.floor((series.length - 1) / 3), Math.floor(2 * (series.length - 1) / 3), series.length - 1])].filter((index) => index >= 0) : [];
  const span = series.length > 1 ? new Date(series.at(-1).time) - new Date(series[0].time) : 0;
  const formatter = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', ...(span > 48 * 3600000 ? { day: '2-digit', month: '2-digit' } : { hour: '2-digit', minute: '2-digit' }) });
  return <div className="chart-wrap"><svg viewBox={`0 0 ${width} ${height}`} role="img" aria-labelledby={`${id}-title ${id}-desc`}>
    <title id={`${id}-title`}>Consultas DNS ao longo do período</title><desc id={`${id}-desc`}>{number(series.reduce((sum, point) => sum + point.queries, 0))} consultas DNS, sendo {number(series.reduce((sum, point) => sum + point.blocked, 0))} bloqueadas. Os totais também estão disponíveis nos indicadores acima.</desc>
    {[0, 1, 2, 3, 4].map((index) => <g key={index}><line x1={left} x2={width - right} y1={y(index * ceiling / 4)} y2={y(index * ceiling / 4)} stroke="var(--line)" strokeDasharray={index ? '3 5' : undefined}/><text x={left - 12} y={y(index * ceiling / 4) + 4} textAnchor="end" className="chart-axis">{number(index * ceiling / 4)}</text></g>)}
    {series.length ? <><polygon points={area} fill="var(--subtle)"/><polyline points={points('queries')} fill="none" stroke="var(--muted-text)" strokeWidth="2.5" strokeLinejoin="round"/><polyline points={points('blocked')} fill="none" stroke="var(--red-text)" strokeWidth="2" strokeLinejoin="round"/>{series.length === 1 ? <circle cx={x(0)} cy={y(series[0].queries)} r="4" fill="var(--muted-text)"/> : null}</> : null}
    {ticks.map((index) => <text key={index} x={x(index)} y={height - 6} textAnchor={index === 0 ? 'start' : index === series.length - 1 ? 'end' : 'middle'} className="chart-axis">{formatter.format(new Date(series[index].time))}</text>)}
  </svg></div>;
}
