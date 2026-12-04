import { useId, useState } from 'react';
import { number } from './api';

export const activityLines = [
  { key: 'queries', label: 'Consultas', color: 'var(--muted-text)', area: true },
  { key: 'blocked', label: 'Bloqueadas', color: 'var(--red-text)', width: 2 },
];

const hourFormat = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit' });
const dayFormat = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', day: '2-digit', month: '2-digit' });
const fullFormat = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

/**
 * Line/area chart for a time series. `lines` picks which keys of each point are
 * drawn; a null value breaks the line (no data in that bucket).
 */
export default function Chart({
  series = [],
  lines = activityLines,
  title = 'Consultas DNS ao longo do período',
  description,
  format = number,
  unit = '',
}) {
  const id = useId();
  const [hover, setHover] = useState(null);
  const width = 900, height = 210, left = 46, right = 12, top = 18, bottom = 30;
  const maximum = Math.max(4, ...series.flatMap((point) => lines.map((line) => point[line.key] || 0)));
  const ceiling = Math.ceil(maximum / 4) * 4;
  const x = (index) => left + index * (width - left - right) / Math.max(1, series.length - 1);
  const y = (value) => top + (height - top - bottom) * (1 - value / ceiling);
  // Split into runs so null buckets leave a gap instead of a false zero.
  const runs = (key) => {
    const result = [];
    let current = [];
    series.forEach((point, index) => {
      if (point[key] === null || point[key] === undefined) { if (current.length) result.push(current); current = []; }
      else current.push([index, point[key]]);
    });
    if (current.length) result.push(current);
    return result;
  };
  const ticks = series.length ? [...new Set([0, Math.floor((series.length - 1) / 3), Math.floor(2 * (series.length - 1) / 3), series.length - 1])].filter((index) => index >= 0) : [];
  const span = series.length > 1 ? new Date(series.at(-1).time) - new Date(series[0].time) : 0;
  const formatter = span > 48 * 3600000 ? dayFormat : hourFormat;
  const defaultDescription = lines.map((line) => `${number(Math.round(series.reduce((sum, point) => sum + (point[line.key] || 0), 0)))} ${line.label.toLowerCase()}`).join(', ');
  const onMove = (event) => {
    if (!series.length) return;
    const box = event.currentTarget.getBoundingClientRect();
    const position = (event.clientX - box.left) / box.width * width;
    setHover(Math.max(0, Math.min(series.length - 1, Math.round((position - left) / ((width - left - right) / Math.max(1, series.length - 1))))));
  };
  const point = hover !== null ? series[hover] : null;
  const label = point ? `${series.length && span > 48 * 3600000 ? dayFormat.format(new Date(point.time)) : fullFormat.format(new Date(point.time))}` : '';
  const rows = point ? lines.map((line) => `${line.label}: ${point[line.key] === null || point[line.key] === undefined ? '—' : `${format(point[line.key])}${unit}`}`) : [];
  const boxWidth = 170, boxHeight = 18 + rows.length * 15;
  const boxX = point ? Math.min(Math.max(x(hover) + 10, left), width - right - boxWidth) : 0;
  return <div className="chart-wrap"><svg viewBox={`0 0 ${width} ${height}`} role="img" aria-labelledby={`${id}-title ${id}-desc`} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
    <title id={`${id}-title`}>{title}</title><desc id={`${id}-desc`}>{description ?? `${defaultDescription}. Os totais também estão disponíveis nos indicadores acima.`}</desc>
    {[0, 1, 2, 3, 4].map((index) => <g key={index}><line x1={left} x2={width - right} y1={y(index * ceiling / 4)} y2={y(index * ceiling / 4)} stroke="var(--line)" strokeDasharray={index ? '3 5' : undefined}/><text x={left - 12} y={y(index * ceiling / 4) + 4} textAnchor="end" className="chart-axis">{number(index * ceiling / 4)}</text></g>)}
    {series.length ? lines.map((line) => <g key={line.key}>
      {runs(line.key).map((run, index) => <g key={index}>
        {line.area && run.length > 1 ? <polygon points={`${x(run[0][0])},${y(0)} ${run.map(([at, value]) => `${x(at)},${y(value)}`).join(' ')} ${x(run.at(-1)[0])},${y(0)}`} fill="var(--subtle)"/> : null}
        {run.length > 1 ? <polyline points={run.map(([at, value]) => `${x(at)},${y(value)}`).join(' ')} fill="none" stroke={line.color} strokeWidth={line.width ?? 2.5} strokeLinejoin="round"/> : <circle cx={x(run[0][0])} cy={y(run[0][1])} r="4" fill={line.color}/>}
      </g>)}
    </g>) : null}
    {ticks.map((index) => <text key={index} x={x(index)} y={height - 6} textAnchor={index === 0 ? 'start' : index === series.length - 1 ? 'end' : 'middle'} className="chart-axis">{formatter.format(new Date(series[index].time))}</text>)}
    {point ? <g pointerEvents="none">
      <line x1={x(hover)} x2={x(hover)} y1={top} y2={y(0)} stroke="var(--faint)" strokeDasharray="3 3"/>
      {lines.filter((line) => point[line.key] !== null && point[line.key] !== undefined).map((line) => <circle key={line.key} cx={x(hover)} cy={y(point[line.key])} r="4" fill={line.color} stroke="var(--surface)" strokeWidth="2"/>)}
      <rect x={boxX} y={top} width={boxWidth} height={boxHeight} rx="6" fill="var(--surface)" stroke="var(--line-strong)"/>
      <text x={boxX + 10} y={top + 14} className="chart-tip-title">{label}</text>
      {rows.map((row, index) => <text key={row} x={boxX + 10} y={top + 30 + index * 15} className="chart-tip">{row}</text>)}
    </g> : null}
  </svg></div>;
}
