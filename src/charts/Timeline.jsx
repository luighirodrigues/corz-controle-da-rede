import { useEffect, useRef, useState } from 'react';
import { duration, durationWords, number } from '../api';

const toMinutes = (clock) => { const [hour, minute] = clock.split(':').map(Number); return hour * 60 + minute; };
const plural = (count, one, many) => `${number(count)} ${count === 1 ? one : many}`;
const ticks = [0, 3, 6, 9, 12, 15, 18, 21, 24];
const GENERAL_HEIGHT = 14, SITE_HEIGHT = 10, GENERAL_ROW = 24, SITE_ROW = 17, AXIS = 20;

/** Pieces of a "Das/Até" window as [startMinute, endMinute] over one day (a window crossing midnight is two pieces). */
function windowPieces(window) {
  if (!window) return [];
  const start = toMinutes(window.from), end = toMinutes(window.to);
  return start < end ? [[start, end]] : [[start, 1440], [0, end]];
}

/**
 * Compact one-day timeline: a "Geral" row (every query) plus the top sites, hand-drawn SVG.
 * data = /client-day response. Hovering or focusing a block shows its time and busiest sites; clicking does nothing.
 */
export default function Timeline({ data, window = null }) {
  const holder = useRef(null);
  const [width, setWidth] = useState(720);
  const [tip, setTip] = useState(null);
  useEffect(() => {
    const element = holder.current;
    if (!element) return undefined;
    const measure = () => setWidth(Math.max(280, Math.floor(element.clientWidth)));
    measure();
    if (typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const labelWidth = width < 480 ? 84 : 110, right = 12, plot = width - labelWidth - right;
  const x = (minutes) => labelWidth + minutes / 1440 * plot;
  const sites = data.sites, hasOthers = data.others.domains > 0;
  const siteTop = GENERAL_ROW;
  const axisY = GENERAL_ROW + (sites.length + (hasOthers ? 1 : 0)) * SITE_ROW + 4;
  const height = axisY + AXIS;
  const blockWidth = (start, end) => Math.max(3, x(Math.min(1440, toMinutes(end) + 1)) - x(toMinutes(start)));

  function show(event, text) {
    const box = holder.current.getBoundingClientRect(), target = event.currentTarget.getBoundingClientRect();
    const half = Math.min(150, box.width / 2); // the tip is centered on the block and must stay inside the chart
    setTip({ text, maxWidth: half * 2, left: Math.min(Math.max(half, target.left - box.left + target.width / 2), box.width - half), top: target.top - box.top });
  }
  const hide = () => setTip(null);
  const summary = `${data.summary.first}–${data.summary.last}, ${durationWords(data.summary.activeMinutes)} ativo, ${plural(data.summary.queries, 'consulta', 'consultas')}.`;

  return <div className="timeline" ref={holder}>
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="group" aria-labelledby="timeline-title timeline-desc">
      <title id="timeline-title">{`Linha do tempo de ${data.date}`}</title>
      <desc id="timeline-desc">{summary}</desc>
      {windowPieces(window).map(([start, end]) => <rect key={start} className="timeline-window" x={x(start)} y={0} width={x(end) - x(start)} height={axisY}/>)}
      {ticks.map((hour) => <g key={hour}>
        <line className="timeline-grid" x1={x(hour * 60)} x2={x(hour * 60)} y1={0} y2={axisY}/>
        <text className="timeline-axis" x={x(hour * 60)} y={axisY + 14} textAnchor={hour === 0 ? 'start' : hour === 24 ? 'end' : 'middle'}>{String(hour).padStart(2, '0')}</text>
      </g>)}

      <text className="timeline-label timeline-label-general" x={0} y={GENERAL_ROW / 2 + 4}>Geral</text>
      {data.general.map((block) => {
        const text = `${block.start}–${block.end} · ${plural(block.queries, 'consulta', 'consultas')}${block.top.length ? ` · ${block.top.join(', ')}` : ''}`;
        return <rect key={block.start} className="timeline-block timeline-block-general" tabIndex={0} role="img" aria-label={text}
          x={x(toMinutes(block.start))} y={(GENERAL_ROW - GENERAL_HEIGHT) / 2} width={blockWidth(block.start, block.end)} height={GENERAL_HEIGHT} rx={3}
          onPointerEnter={(event) => show(event, text)} onPointerLeave={hide} onFocus={(event) => show(event, text)} onBlur={hide}/>;
      })}

      {sites.map((site, index) => {
        const y = siteTop + index * SITE_ROW;
        return <g key={site.domain}>
          <text className="timeline-label" x={0} y={y + SITE_ROW / 2 + 3}>{site.domain.length > (width < 480 ? 12 : 16) ? `${site.domain.slice(0, width < 480 ? 11 : 15)}…` : site.domain}<title>{`${site.domain} · ${duration(site.activeMinutes)} ativo`}</title></text>
          {site.sessions.map((session) => {
            const text = `${site.domain} · ${session.start}–${session.end} · ${plural(session.queries, 'consulta', 'consultas')}`;
            return <rect key={session.start} className="timeline-block timeline-block-site" tabIndex={0} role="img" aria-label={text}
              x={x(toMinutes(session.start))} y={y + (SITE_ROW - SITE_HEIGHT) / 2} width={blockWidth(session.start, session.end)} height={SITE_HEIGHT} rx={2}
              onPointerEnter={(event) => show(event, text)} onPointerLeave={hide} onFocus={(event) => show(event, text)} onBlur={hide}/>;
          })}
        </g>;
      })}
      {hasOthers ? <text className="timeline-label timeline-others" x={0} y={siteTop + sites.length * SITE_ROW + SITE_ROW / 2 + 3}>{`+${data.others.domains} ${data.others.domains === 1 ? 'site' : 'sites'} · ${duration(data.others.activeMinutes)}`}</text> : null}
    </svg>
    {tip ? <div className="chart-tooltip timeline-tip" role="presentation" style={{ left: tip.left, top: tip.top, maxWidth: tip.maxWidth }}>{tip.text}</div> : null}
  </div>;
}
