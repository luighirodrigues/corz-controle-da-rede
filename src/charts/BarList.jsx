import { number } from '../api';

/** Horizontal bars, one row per item. `href` makes a row a link; `format` renders the value (default: number). items: [{key,label,detail?,value,href?}] */
export default function BarList({ items, unit = 'consultas', label, format = number }) {
  const maximum = Math.max(1, ...items.map((item) => item.value));
  return <ol className="bar-list" aria-label={label}>
    {items.map((item) => {
      const body = <>
        <span className="bar-label"><strong title={item.label}>{item.label}</strong>{item.detail ? <span>{item.detail}</span> : null}</span>
        <span className="bar-track" aria-hidden="true"><span className="bar-fill" style={{ width: `${Math.max(2, item.value * 100 / maximum)}%` }}/></span>
        <span className="bar-value numeric">{format(item.value)}<span className="sr-only"> {unit}</span></span>
      </>;
      return <li key={item.key}>{item.href ? <a className="bar-row" href={item.href}>{body}</a> : <div className="bar-row">{body}</div>}</li>;
    })}
  </ol>;
}
