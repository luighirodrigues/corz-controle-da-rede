import { useId, useState } from 'react';
import { number } from '../api';

const SIZE = 160, CENTER = SIZE / 2, RADIUS = 58, STROKE = 24, GAP = 2;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

/**
 * Donut with up to 5 slices plus "Outros". Colors follow slot order (--viz-1..5), never rank.
 * items: [{key,label,value,icon?}]. Percentages are of `total`.
 */
export default function Donut({ title, items, others = 0, total, unit = 'consultas' }) {
  const id = useId();
  const [active, setActive] = useState(null);
  const slices = [...items.map((item, index) => ({ ...item, color: `var(--viz-${index + 1})` })), ...(others > 0 ? [{ key: '__others', label: 'Outros', value: others, color: 'var(--viz-other)' }] : [])];
  const percent = (value) => total ? `${(value * 100 / total).toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%` : '0%';
  let offset = 0;
  const arcs = slices.map((slice) => {
    const length = total ? slice.value / total * CIRCUMFERENCE : 0;
    const arc = { ...slice, length, offset };
    offset += length;
    return arc;
  });
  const focus = active === null ? null : slices.find((slice) => slice.key === active);
  const description = slices.map((slice) => `${slice.label}: ${percent(slice.value)}, ${number(slice.value)} ${unit}`).join('; ');
  return <div className="donut">
    <svg viewBox={`0 0 ${SIZE} ${SIZE}`} role="img" aria-labelledby={`${id}-title ${id}-desc`} className="donut-svg">
      <title id={`${id}-title`}>{title}</title><desc id={`${id}-desc`}>{description || 'Sem dados.'}</desc>
      <circle cx={CENTER} cy={CENTER} r={RADIUS} fill="none" stroke="var(--subtle)" strokeWidth={STROKE}/>
      <g transform={`rotate(-90 ${CENTER} ${CENTER})`}>
        {arcs.map((arc) => arc.length > 0 ? <circle key={arc.key} cx={CENTER} cy={CENTER} r={RADIUS} fill="none" stroke={arc.color} strokeWidth={active === arc.key ? STROKE + 4 : STROKE}
          strokeDasharray={`${Math.max(0, arc.length - (arcs.length > 1 ? GAP : 0))} ${CIRCUMFERENCE}`} strokeDashoffset={-arc.offset}
          opacity={active === null || active === arc.key ? 1 : 0.45} onMouseEnter={() => setActive(arc.key)} onMouseLeave={() => setActive(null)}><title>{`${arc.label}: ${percent(arc.value)} (${number(arc.value)} ${unit})`}</title></circle> : null)}
      </g>
      <text x={CENTER} y={CENTER - 2} textAnchor="middle" className="donut-center-value">{focus ? percent(focus.value) : number(total)}</text>
      <text x={CENTER} y={CENTER + 14} textAnchor="middle" className="donut-center-label">{focus ? focus.label.slice(0, 18) : unit}</text>
    </svg>
    <ul className="donut-legend">
      {slices.map((slice) => <li key={slice.key} className={active === slice.key ? 'is-active' : undefined} onMouseEnter={() => setActive(slice.key)} onMouseLeave={() => setActive(null)}>
        <i style={{ background: slice.color }} aria-hidden="true"/>
        {slice.icon ? <img src={slice.icon} alt="" width="16" height="16"/> : null}
        <span className="donut-name" title={slice.label}>{slice.label}</span>
        <span className="donut-pct numeric">{percent(slice.value)}</span>
        <span className="donut-count numeric">{number(slice.value)}</span>
      </li>)}
    </ul>
  </div>;
}
