import test from 'node:test';
import assert from 'node:assert/strict';
import { createElement, act } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { createRoot } from 'react-dom/client';
import { createServer } from 'vite';
import { Window } from 'happy-dom';

test('frontend handles empty charts, changes of filter and completed background import', async (t) => {
  const vite = await createServer({ server: { middlewareMode: true }, appType: 'custom' });
  const browser = new Window({ url: 'http://localhost:3080' });
  const originalFetch = globalThis.fetch;
  const originalInterval = globalThis.setInterval;
  const originalClearInterval = globalThis.clearInterval;
  const installed = ['window', 'document', 'navigator', 'HTMLElement', 'location', 'IS_REACT_ACT_ENVIRONMENT'];
  const descriptors = installed.map((key) => [key, Object.getOwnPropertyDescriptor(globalThis, key)]);
  for (const key of installed) Object.defineProperty(globalThis, key, { value: key === 'IS_REACT_ACT_ENVIRONMENT' ? true : browser[key], configurable: true, writable: true });
  try {
    await t.test('empty series renders without crashing', async () => {
      const { default: Chart } = await vite.ssrLoadModule('/src/Chart.jsx');
      const markup = renderToStaticMarkup(createElement(Chart, { series: [] }));
      assert.match(markup, /Consultas DNS/);
      assert.doesNotMatch(markup, /Invalid Date/);
    });

    await t.test('failed request for a new filter cannot show the previous filter results', async () => {
      const { useResource } = await vite.ssrLoadModule('/src/hooks.js');
      globalThis.fetch = async (path) => path.endsWith('/first')
        ? { ok: true, json: async () => ({ name: 'old-filter-results' }) }
        : { ok: false, status: 502, json: async () => ({ error: 'Falhou' }) };
      function Probe({ path }) { const state = useResource(path); return createElement('div', null, `${state.data?.name || 'no-data'} ${state.error?.message || ''}`); }
      const container = document.createElement('div'); document.body.append(container);
      const root = createRoot(container);
      try {
        await act(async () => { root.render(createElement(Probe, { path: '/first' })); });
        assert.match(container.textContent, /old-filter-results/);
        await act(async () => { root.render(createElement(Probe, { path: '/second' })); });
        assert.match(container.textContent, /Falhou/);
        assert.doesNotMatch(container.textContent, /old-filter-results/);
      } finally { await act(async () => root.unmount()); container.remove(); }
    });

    await t.test('background sync completion refreshes overview queries', async () => {
      const { default: App } = await vite.ssrLoadModule('/src/App.jsx');
      const timers = [];
      globalThis.setInterval = (callback, milliseconds) => { const timer = { callback, milliseconds }; timers.push(timer); return timer; };
      globalThis.clearInterval = () => {};
      let completed = false, overviewCalls = 0;
      globalThis.fetch = async (path) => {
        let data;
        if (path.endsWith('/session')) data = { user: { id: 1, name: 'Admin', username: 'admin', role: 'admin' }, csrfToken: 'test', setupRequired: false };
        else if (path.endsWith('/status')) data = { resolver: { connected: true, protectionEnabled: true }, sync: { running: !completed, complete: completed, lastSuccess: completed ? '2026-10-22T12:00:00Z' : null, gaps: [] }, retentionDays: 90 };
        else if (path.includes('/overview?')) { overviewCalls++; data = { totals: { queries: completed ? 1 : 0, blocked: 0, domains: 0, clients: 0 }, series: [], topDomains: [], topBlocked: [] }; }
        else if (path.includes('/insights?')) data = { period: {}, window: null, sites: { items: [], others: 0, total: 0, hidden: { queries: 0, domains: 0, applied: true } }, apps: { items: [], others: 0, identified: 0, identifiedPct: 0 }, devices: [], heatmap: [] };
        else data = { items: [] };
        return { ok: true, json: async () => data };
      };
      const container = document.createElement('div'); document.body.append(container);
      const root = createRoot(container);
      try {
        await act(async () => { root.render(createElement(App)); });
        const before = overviewCalls;
        assert.ok(before > 0);
        completed = true;
        const statusTimer = timers.find((timer) => timer.milliseconds === 15000);
        assert.ok(statusTimer);
        await act(async () => { statusTimer.callback(); });
        assert.ok(overviewCalls > before, 'Overview must reload when lastSuccess changes');
      } finally { await act(async () => root.unmount()); container.remove(); }
    });
  } finally {
    globalThis.fetch = originalFetch;
    globalThis.setInterval = originalInterval;
    globalThis.clearInterval = originalClearInterval;
    for (const [key, descriptor] of descriptors) { if (descriptor) Object.defineProperty(globalThis, key, descriptor); else delete globalThis[key]; }
    await vite.close();
    await browser.happyDOM.close();
  }
});
