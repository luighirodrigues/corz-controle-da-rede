import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement, act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createRoot } from 'react-dom/client';
import { createServer } from 'vite';
import { Window } from 'happy-dom';

const insights = (extra = {}) => ({
  period: { from: '2026-10-28T00:00:00.000Z', to: '2026-10-29T00:00:00.000Z' }, window: null,
  sites: { items: [{ domain: 'globo.com', queries: 60 }, { domain: 'uol.com.br', queries: 20 }], others: 20, total: 100, hidden: { queries: 8, domains: 2, applied: true } },
  apps: { items: [{ id: 'youtube', name: 'YouTube', queries: 30, icon: 'data:image/svg+xml;base64,PHN2Zy8+' }], others: 10, identified: 40, identifiedPct: 40 },
  devices: [{ id: '192.168.112.20', name: 'Ana', queries: 812, blocked: 3 }, { id: '192.168.112.31', name: '192.168.112.31', queries: 400, blocked: 0 }],
  heatmap: [{ weekday: 1, hour: 8, queries: 50 }, { weekday: 3, hour: 12, queries: 10 }],
  ...extra,
});
const overview = { totals: { queries: 100, blocked: 0, domains: 2, clients: 2 }, series: [], topDomains: [{ domain: 'globo.com', queries: 60, blocked: 0, lastSeen: '2026-10-28T12:00:00Z' }], topBlocked: [] };
const latency = { period: {}, availableFrom: '2026-10-27T12:00:00.000Z', summary: { avgMs: 44.3, p95Ms: 120, cachedPct: 58, avgAllMs: 19.2, upstreamQueries: 6283 }, series: [{ time: '2026-10-28T00:00:00.000Z', avgMs: 40, queries: 5 }, { time: '2026-10-28T01:00:00.000Z', avgMs: null, queries: 0 }, { time: '2026-10-28T02:00:00.000Z', avgMs: 50, queries: 5 }], upstreams: [{ upstream: '8.8.8.8:53', avgMs: 45, queries: 4277 }, { upstream: 'tls://dns.google:853', avgMs: 93, queries: 2006 }], slowDomains: [{ domain: 'lento.com', avgMs: 300, queries: 25 }] };

test('chart components render values, legends and accessible text', async (t) => {
  const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' });
  t.after(() => vite.close());
  const { default: Donut } = await vite.ssrLoadModule('/src/charts/Donut.jsx');
  const { default: Heatmap } = await vite.ssrLoadModule('/src/charts/Heatmap.jsx');
  const { default: BarList } = await vite.ssrLoadModule('/src/charts/BarList.jsx');
  const { default: Chart } = await vite.ssrLoadModule('/src/Chart.jsx');

  const donut = renderToStaticMarkup(createElement(Donut, { title: 'Sites', items: [{ key: 'a', label: 'a.com', value: 60 }, { key: 'b', label: 'b.com', value: 20 }], others: 20, total: 100 }));
  assert.match(donut, /a\.com/);
  assert.match(donut, /Outros/);
  assert.match(donut, /60%/);
  assert.match(donut, /var\(--viz-1\)/);
  assert.match(donut, /<desc[^>]*>a\.com: 60%, 60 consultas; b\.com: 20%, 20 consultas; Outros: 20%, 20 consultas<\/desc>/);
  assert.doesNotThrow(() => renderToStaticMarkup(createElement(Donut, { title: 'Vazio', items: [], others: 0, total: 0 })));
  assert.doesNotMatch(renderToStaticMarkup(createElement(Donut, { title: 'Vazio', items: [], others: 0, total: 0 })), /NaN/);

  const heat = renderToStaticMarkup(createElement(Heatmap, { cells: insights().heatmap, window: { from: '08:00', to: '09:00' } }));
  assert.equal((heat.match(/heatmap-cell/g) ?? []).length, 7 * 24);
  assert.match(heat, /segunda-feira, 08 horas: 50 consultas/);
  assert.match(heat, /heat-5 is-selected/, 'busiest cell inside the window is selected');
  assert.equal((heat.match(/is-selected/g) ?? []).length, 7, 'window covers one hour on all 7 days');
  assert.doesNotThrow(() => renderToStaticMarkup(createElement(Heatmap, { cells: [] })));

  const bars = renderToStaticMarkup(createElement(BarList, { items: [{ key: 'a', label: 'Ana', detail: '10.0.0.1', value: 812, href: '#clients?client=10.0.0.1' }] }));
  assert.match(bars, /href="#clients\?client=10\.0\.0\.1"/);
  assert.match(bars, /812/);

  const line = renderToStaticMarkup(createElement(Chart, { series: latency.series, lines: [{ key: 'avgMs', label: 'Tempo médio', color: 'red' }], title: 'Latência', unit: ' ms' }));
  assert.match(line, /Latência/);
  assert.doesNotMatch(line, /NaN|Invalid Date/);
});

async function mount(t, { role = 'admin', hash = '', route = {} }) {
  const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' });
  const browser = new Window({ url: `http://localhost:3080/${hash}` });
  const originalFetch = globalThis.fetch;
  const installed = ['window', 'document', 'navigator', 'HTMLElement', 'location', 'history', 'IS_REACT_ACT_ENVIRONMENT'];
  const descriptors = installed.map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]);
  for (const key of installed) Object.defineProperty(globalThis, key, { value: key === 'IS_REACT_ACT_ENVIRONMENT' ? true : browser[key], configurable: true, writable: true });
  const calls = [];
  globalThis.fetch = async (path, init = {}) => {
    const url = String(path).replace(/^\/api/, '');
    calls.push({ url, method: init.method ?? 'GET', body: init.body });
    const base = url.split('?')[0];
    let data = { items: [] };
    if (base === '/session') data = { user: { id: 1, name: 'Fulano', username: 'f', role }, csrfToken: 't', setupRequired: false };
    else if (base === '/status') data = { resolver: { connected: true, protectionEnabled: true }, sync: { running: false, complete: true, lastSuccess: '2026-10-28T12:00:00Z', gaps: [] }, retentionDays: 90 };
    else if (base === '/overview') data = overview;
    else if (base === '/insights') data = insights();
    else if (base === '/latency') data = latency;
    else if (base === '/hidden-domains') data = { items: ['googleapis.com', 'apple.com'] };
    if (route[base]) data = typeof route[base] === 'function' ? route[base](url, init) : route[base];
    return { ok: true, status: 200, json: async () => data };
  };
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  const { default: App } = await vite.ssrLoadModule('/src/App.jsx');
  await act(async () => { root.render(createElement(App)); });
  t.after(async () => {
    await act(async () => root.unmount()); container.remove();
    globalThis.fetch = originalFetch;
    for (const [key, descriptor] of descriptors) { if (descriptor) Object.defineProperty(globalThis, key, descriptor); else delete globalThis[key]; }
    await vite.close(); await browser.happyDOM.close();
  });
  const settle = () => act(async () => { await new Promise((resolve) => setTimeout(resolve, 20)); });
  await settle();
  return { container, calls, settle, browser };
}

test('dashboard shows donuts, heatmap, devices and sends the hour window from the URL', async (t) => {
  const { container, calls } = await mount(t, { hash: '#dashboard?range=7d&hourFrom=08:00&hourTo=11:30', route: { '/insights': insights({ window: { from: '08:00', to: '11:30' } }) } });
  const insightCall = calls.find((call) => call.url.startsWith('/insights'));
  assert.ok(insightCall, 'insights requested');
  assert.match(insightCall.url, /range=7d/);
  assert.match(insightCall.url, /hourFrom=08%3A00/);
  assert.match(insightCall.url, /hourTo=11%3A30/);
  assert.match(calls.find((call) => call.url.startsWith('/overview')).url, /hourFrom=08%3A00/);
  assert.equal(container.querySelector('#main-content input[type="time"]').value, '08:00');
  const text = container.textContent;
  for (const expected of ['Sites', 'Aplicativos', 'globo.com', 'YouTube', '8 consultas de sistema ocultas', 'Mostrar tudo', 'Domínios ocultos (2)', 'Ana', '40% das consultas foram identificadas', 'Dispositivos que mais consultam', 'das 08:00 às 11:30']) assert.ok(text.includes(expected), expected);
  assert.equal(container.querySelectorAll('.heatmap-cell').length, 168);
  assert.ok(container.querySelector('.bar-row[href="#clients?client=192.168.112.20"]'));
  assert.ok([...container.querySelectorAll('nav a')].some((link) => link.textContent === 'Desempenho'));
});

test('clicking a heatmap hour sets Das/Até and the URL; "Mostrar tudo" asks for showHidden', async (t) => {
  const { container, calls, settle, browser } = await mount(t, { hash: '#dashboard' });
  const cell = [...container.querySelectorAll('.heatmap-cell')].find((button) => button.getAttribute('aria-label').startsWith('segunda-feira, 23 horas'));
  await act(async () => { cell.click(); });
  await settle();
  assert.match(browser.location.hash, /^#dashboard\?.*hourFrom=23%3A00.*hourTo=00%3A00/);
  assert.match(calls.at(-1).url, /^\/(insights|overview)\?.*hourFrom=23%3A00&hourTo=00%3A00/);
  const [from, to] = container.querySelectorAll('#main-content input[type="time"]');
  assert.deepEqual([from.value, to.value], ['23:00', '00:00']);
  const clear = [...container.querySelectorAll('button')].find((button) => button.textContent === 'Limpar horário');
  await act(async () => { clear.click(); });
  await settle();
  assert.doesNotMatch(calls.at(-1).url, /hourFrom/);

  const showAll = [...container.querySelectorAll('button')].find((button) => button.textContent === 'Mostrar tudo');
  await act(async () => { showAll.click(); });
  await settle();
  assert.ok(calls.some((call) => call.url.startsWith('/insights') && call.url.includes('showHidden=1')));
});

test('a single or equal hour is not sent to the API', async (t) => {
  const { calls } = await mount(t, { hash: '#dashboard?hourFrom=08:00&hourTo=08:00' });
  assert.ok(calls.filter((call) => call.url.startsWith('/insights')).every((call) => !call.url.includes('hour')));
});

test('hidden domains: admin edits, reader only views', async (t) => {
  const admin = await mount(t, { hash: '#dashboard' });
  const open = (root) => [...root.container.querySelectorAll('button')].find((button) => button.textContent.startsWith('Domínios ocultos'));
  await act(async () => { open(admin).click(); });
  await admin.settle();
  const dialog = admin.container.querySelector('dialog');
  assert.ok(dialog.querySelector('#hidden-domain-input'), 'admin has the add field');
  assert.ok(dialog.querySelector('button[aria-label="Remover apple.com"]'));
  assert.ok([...dialog.querySelectorAll('button')].some((button) => button.textContent === 'Salvar'));
});

test('hidden domains modal for a reader has no edit controls', async (t) => {
  const reader = await mount(t, { role: 'viewer', hash: '#dashboard' });
  const open = [...reader.container.querySelectorAll('button')].find((button) => button.textContent.startsWith('Domínios ocultos'));
  await act(async () => { open.click(); });
  await reader.settle();
  const dialog = reader.container.querySelector('dialog');
  assert.match(dialog.textContent, /googleapis\.com/);
  assert.equal(dialog.querySelector('#hidden-domain-input'), null);
  assert.equal(dialog.querySelector('button[aria-label^="Remover"]'), null);
  assert.ok(![...dialog.querySelectorAll('button')].some((button) => button.textContent === 'Salvar'));
  assert.ok([...dialog.querySelectorAll('button')].some((button) => button.textContent === 'Fechar'));
});

test('empty dashboard shows empty states, not charts', async (t) => {
  const empty = insights({ sites: { items: [], others: 0, total: 0, hidden: { queries: 0, domains: 0, applied: true } }, apps: { items: [], others: 0, identified: 0, identifiedPct: 0 }, devices: [], heatmap: [] });
  const { container } = await mount(t, { hash: '#dashboard', route: { '/insights': empty, '/overview': { ...overview, topDomains: [] } } });
  assert.equal(container.querySelectorAll('.donut').length, 0);
  assert.equal(container.querySelectorAll('.heatmap-cell').length, 0);
  assert.equal(container.querySelectorAll('.insight-empty').length, 4);
  assert.doesNotMatch(container.textContent, /NaN/);
});

test('Desempenho page shows indicators, servers, slow sites and the explanation', async (t) => {
  const { container, calls } = await mount(t, { hash: '#performance?range=24h' });
  assert.equal(container.querySelector('h1').textContent, 'Desempenho');
  assert.match(calls.find((call) => call.url.startsWith('/latency')).url, /range=24h/);
  const text = container.textContent;
  for (const expected of ['Média sem cache', '44,3 ms', '120 ms', '58%', '19,2 ms', '8.8.8.8:53', 'tls://dns.google:853', '93 ms', 'lento.com', 'Não é o tempo de carregar a página nem a latência do link']) assert.ok(text.includes(expected), expected);
  assert.ok(container.querySelector('.chart-wrap svg'));
});

test('Desempenho page without measurements explains when latency starts', async (t) => {
  const none = { ...latency, summary: { avgMs: null, p95Ms: null, cachedPct: null, avgAllMs: null, upstreamQueries: 0 }, series: [], upstreams: [], slowDomains: [] };
  const { container } = await mount(t, { hash: '#performance', route: { '/latency': none } });
  assert.match(container.textContent, /Sem medições de tempo neste período/);
  assert.match(container.textContent, /Latência disponível desde/);
  assert.doesNotMatch(container.textContent, /NaN/);
});
