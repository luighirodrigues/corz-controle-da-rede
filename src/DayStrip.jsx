import { useEffect, useRef } from 'react';
import { duration, durationWords } from './api';

const SHORT = ['dom', 'seg', 'ter', 'qua', 'qui', 'sex', 'sáb'];
const LONG = ['domingo', 'segunda-feira', 'terça-feira', 'quarta-feira', 'quinta-feira', 'sexta-feira', 'sábado'];
const FULL_BAR_MINUTES = 12 * 60;

/** "2026-11-05" -> weekday names and "05/11". The date is a Brasilia calendar day, so noon UTC is safe from zone shifts. */
export function dayNames(date) {
  const weekday = new Date(`${date}T12:00:00Z`).getUTCDay();
  const [, month, day] = date.split('-');
  return { short: SHORT[weekday], long: LONG[weekday], label: `${day}/${month}` };
}

/** One button per day of the period, oldest first. days = /client-activity `days`. */
export default function DayStrip({ days, selected, onSelect }) {
  const strip = useRef(null);
  useEffect(() => {
    const container = strip.current, button = container?.querySelector('[aria-pressed="true"]');
    if (!container || !button) return;
    container.scrollTo?.({ left: button.offsetLeft - (container.clientWidth - button.offsetWidth) / 2, behavior: 'auto' });
  }, [selected, days.length]);
  return <div className="day-strip" ref={strip} role="group" aria-label="Dias do período">
    {days.map((day) => {
      const names = dayNames(day.date), used = day.activeMinutes > 0, pressed = day.date === selected;
      const spoken = used ? `${names.long}, ${names.label}: das ${day.first} às ${day.last}, ${durationWords(day.activeMinutes)} ativo` : `${names.long}, ${names.label}: sem uso`;
      return <button type="button" key={day.date} className={`day-button ${pressed ? 'is-selected' : ''} ${used ? '' : 'is-empty'}`} aria-pressed={pressed} aria-label={spoken} onClick={() => onSelect(day.date)}>
        <span className="day-name" aria-hidden="true">{names.short} {names.label}</span>
        <span className="day-range numeric" aria-hidden="true">{used ? `${day.first}–${day.last}` : 'sem uso'}</span>
        <span className="day-bar" aria-hidden="true"><i style={{ width: `${Math.min(100, day.activeMinutes * 100 / FULL_BAR_MINUTES)}%` }}/></span>
        <span className="day-total numeric" aria-hidden="true">{used ? duration(day.activeMinutes) : ' '}</span>
      </button>;
    })}
  </div>;
}
