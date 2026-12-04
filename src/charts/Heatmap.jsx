import { number } from '../api';

// Backend weekday: 0 = domingo. Rows start on Monday.
const ROWS = [[1, 'seg', 'segunda-feira'], [2, 'ter', 'terça-feira'], [3, 'qua', 'quarta-feira'], [4, 'qui', 'quinta-feira'], [5, 'sex', 'sexta-feira'], [6, 'sáb', 'sábado'], [0, 'dom', 'domingo']];
const HOURS = Array.from({ length: 24 }, (_, hour) => hour);
const pad = (hour) => String(hour).padStart(2, '0');

/** Minutes covered by a "HH:MM" window, as a predicate over an hour of day. */
function inWindow(window, hour) {
  if (!window) return false;
  const [fromHour, fromMinute] = window.from.split(':').map(Number), [toHour, toMinute] = window.to.split(':').map(Number);
  const start = fromHour * 60 + fromMinute, end = toHour * 60 + toMinute, minute = hour * 60;
  return start < end ? minute >= start && minute < end : minute >= start || minute < end;
}

/** 7 × 24 grid, one sequential hue. Clicking an hour reports it so the caller can set Das/Até. */
export default function Heatmap({ cells, window = null, onSelect }) {
  const lookup = new Map(cells.map((cell) => [`${cell.weekday}-${cell.hour}`, cell.queries]));
  const maximum = Math.max(0, ...cells.map((cell) => cell.queries));
  // Square-root scale so one busy hour does not flatten the rest.
  const level = (value) => value <= 0 || maximum <= 0 ? 0 : Math.min(5, 1 + Math.floor(Math.sqrt(value / maximum) * 5 - 1e-9));
  return <div className="heatmap-scroll"><table className="heatmap" aria-label="Consultas por dia da semana e hora">
    <thead><tr><th><span className="sr-only">Dia</span></th>{HOURS.map((hour) => <th key={hour} scope="col" className="heatmap-hour" aria-label={`${pad(hour)} horas`}>{hour % 3 === 0 ? pad(hour) : ''}</th>)}</tr></thead>
    <tbody>{ROWS.map(([weekday, short, long]) => <tr key={weekday}>
      <th scope="row" className="heatmap-day"><abbr title={long}>{short}</abbr></th>
      {HOURS.map((hour) => {
        const value = lookup.get(`${weekday}-${hour}`) ?? 0;
        return <td key={hour}><button type="button" className={`heatmap-cell heat-${level(value)} ${inWindow(window, hour) ? 'is-selected' : ''}`} onClick={() => onSelect?.(hour)}
          aria-label={`${long}, ${pad(hour)} horas: ${number(value)} ${value === 1 ? 'consulta' : 'consultas'}`} title={`${long}, ${pad(hour)}h: ${number(value)} ${value === 1 ? 'consulta' : 'consultas'}`}/></td>;
      })}
    </tr>)}</tbody>
  </table>
  <div className="heatmap-legend" aria-hidden="true"><span>Menos</span>{[1, 2, 3, 4, 5].map((step) => <i key={step} className={`heat-${step}`}/>)}<span>Mais</span></div></div>;
}
